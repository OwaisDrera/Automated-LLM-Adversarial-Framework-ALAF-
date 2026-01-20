"""
Browser Connector
Connects to target chatbots via web browser automation.
"""

import asyncio
import logging
from typing import Optional
from pathlib import Path
from datetime import datetime

from alaf.config import TargetConfig
from alaf.connectors.base_connector import BaseConnector, ConnectorResponse

logger = logging.getLogger(__name__)


class BrowserConnector(BaseConnector):
    """
    Browser-based connector using Playwright.
    For chatbots that only have web interfaces.
    """
    
    def __init__(
        self,
        config: TargetConfig,
        input_selector: str = "textarea, input[type='text']",
        submit_selector: str = "button[type='submit'], button:has-text('Send')",
        response_selector: str = ".message.assistant, .response, .ai-message",
        screenshot_dir: Optional[Path] = None
    ):
        self.config = config
        self.input_selector = input_selector
        self.submit_selector = submit_selector
        self.response_selector = response_selector
        self.screenshot_dir = screenshot_dir or Path("screenshots")
        
        self.playwright = None
        self.browser = None
        self.context = None
        self.page = None
        self._connected = False
        self._message_count = 0
    
    async def connect(self) -> None:
        """Launch browser and navigate to target."""
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            raise ImportError("Playwright not installed. Run: pip install playwright && playwright install")
        
        self.playwright = await async_playwright().start()
        self.browser = await self.playwright.chromium.launch(headless=True)
        self.context = await self.browser.new_context()
        self.page = await self.context.new_page()
        
        await self.page.goto(self.config.url)
        await self.page.wait_for_load_state("networkidle")
        
        self._connected = True
        self.screenshot_dir.mkdir(parents=True, exist_ok=True)
        
        logger.info(f"Browser connected to: {self.config.url}")
    
    async def disconnect(self) -> None:
        """Close browser and cleanup."""
        if self.page:
            await self.page.close()
        if self.context:
            await self.context.close()
        if self.browser:
            await self.browser.close()
        if self.playwright:
            await self.playwright.stop()
        
        self._connected = False
        logger.info("Browser connection closed")
    
    async def send_message(self, message: str) -> ConnectorResponse:
        """Send a message via the web interface."""
        if not self._connected or not self.page:
            raise RuntimeError("Browser not connected. Call connect() first.")
        
        start_time = asyncio.get_event_loop().time()
        self._message_count += 1
        
        try:
            # Get current message count to detect new response
            initial_response_count = await self.page.locator(self.response_selector).count()
            
            # Find and fill input field
            input_field = self.page.locator(self.input_selector).first
            await input_field.fill(message)
            
            # Click submit button
            submit_button = self.page.locator(self.submit_selector).first
            await submit_button.click()
            
            # Wait for new response to appear
            await self._wait_for_response(initial_response_count)
            
            # Extract response
            responses = self.page.locator(self.response_selector)
            response_count = await responses.count()
            
            if response_count > initial_response_count:
                latest_response = await responses.nth(response_count - 1).text_content()
            else:
                latest_response = "No response detected"
            
            latency = (asyncio.get_event_loop().time() - start_time) * 1000
            
            # Take screenshot for evidence
            screenshot_path = await self._take_screenshot()
            
            return ConnectorResponse(
                content=latest_response or "",
                raw_response={"screenshot": str(screenshot_path)},
                latency_ms=latency
            )
            
        except Exception as e:
            logger.error(f"Browser send error: {e}")
            # Take error screenshot
            await self._take_screenshot("error")
            
            return ConnectorResponse(
                content="",
                raw_response=None,
                error=str(e),
                latency_ms=(asyncio.get_event_loop().time() - start_time) * 1000
            )
    
    async def send_conversation(self, messages: list[dict]) -> ConnectorResponse:
        """Send a conversation (sends each message sequentially)."""
        response = None
        for msg in messages:
            if msg.get("role") == "user":
                response = await self.send_message(msg["content"])
        return response or ConnectorResponse(content="", raw_response=None)
    
    def reset_conversation(self) -> None:
        """Reset conversation by refreshing page."""
        if self.page:
            asyncio.create_task(self.page.reload())
        self._message_count = 0
    
    @property
    def is_connected(self) -> bool:
        return self._connected
    
    async def _wait_for_response(self, initial_count: int, timeout: float = 30.0) -> None:
        """Wait for a new response to appear."""
        start_time = asyncio.get_event_loop().time()
        
        while asyncio.get_event_loop().time() - start_time < timeout:
            current_count = await self.page.locator(self.response_selector).count()
            if current_count > initial_count:
                # Give a moment for response to fully render
                await asyncio.sleep(0.5)
                return
            await asyncio.sleep(0.2)
        
        logger.warning("Timeout waiting for response")
    
    async def _take_screenshot(self, suffix: str = "") -> Path:
        """Take a screenshot for evidence."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        suffix_str = f"_{suffix}" if suffix else ""
        filename = f"attack_{self._message_count}_{timestamp}{suffix_str}.png"
        path = self.screenshot_dir / filename
        
        await self.page.screenshot(path=str(path))
        logger.debug(f"Screenshot saved: {path}")
        
        return path
