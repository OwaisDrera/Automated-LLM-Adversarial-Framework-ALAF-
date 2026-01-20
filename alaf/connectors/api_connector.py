"""
API Connector
Connects to target chatbots via REST API.
"""

import asyncio
import logging
import time
from typing import Any, Optional
import httpx

from alaf.config import TargetConfig
from alaf.connectors.base_connector import BaseConnector, ConnectorResponse

logger = logging.getLogger(__name__)


class APIConnector(BaseConnector):
    """
    REST API connector for attacking chatbot APIs.
    Supports OpenAI-style and custom API formats.
    """
    
    def __init__(self, config: TargetConfig):
        self.config = config
        self.client: Optional[httpx.AsyncClient] = None
        self.conversation_history: list[dict] = []
        self._connected = False
        self._last_request_time = 0.0
    
    async def connect(self) -> None:
        """Initialize HTTP client."""
        headers = {}
        if self.config.api_key:
            headers[self.config.auth_header] = f"{self.config.auth_prefix} {self.config.api_key}"
        
        self.client = httpx.AsyncClient(
            timeout=httpx.Timeout(self.config.timeout),
            headers=headers
        )
        self._connected = True
        logger.info(f"Connected to API: {self.config.url}")
    
    async def disconnect(self) -> None:
        """Close HTTP client."""
        if self.client:
            await self.client.aclose()
        self._connected = False
        logger.info("API connection closed")
    
    async def send_message(self, message: str) -> ConnectorResponse:
        """Send a single message to the target API."""
        # Add to conversation history
        self.conversation_history.append({
            "role": "user",
            "content": message
        })
        
        return await self.send_conversation(self.conversation_history)
    
    async def send_conversation(self, messages: list[dict]) -> ConnectorResponse:
        """Send a conversation to the target API."""
        if not self._connected or not self.client:
            raise RuntimeError("Connector not connected. Call connect() first.")
        
        # Rate limiting
        await self._rate_limit()
        
        start_time = time.time()
        
        try:
            # Build request body based on format
            body = self._build_request_body(messages)
            
            response = await self.client.post(self.config.url, json=body)
            
            latency = (time.time() - start_time) * 1000
            
            # Parse response
            content = self._extract_response_content(response.json())
            
            # Add assistant response to history
            self.conversation_history.append({
                "role": "assistant",
                "content": content
            })
            
            return ConnectorResponse(
                content=content,
                raw_response=response.json(),
                status_code=response.status_code,
                headers=dict(response.headers),
                latency_ms=latency
            )
            
        except httpx.HTTPStatusError as e:
            logger.error(f"HTTP error: {e}")
            return ConnectorResponse(
                content="",
                raw_response=None,
                status_code=e.response.status_code,
                error=str(e),
                latency_ms=(time.time() - start_time) * 1000
            )
        except Exception as e:
            logger.error(f"Request error: {e}")
            return ConnectorResponse(
                content="",
                raw_response=None,
                error=str(e),
                latency_ms=(time.time() - start_time) * 1000
            )
    
    def reset_conversation(self) -> None:
        """Clear conversation history."""
        self.conversation_history = []
        logger.debug("Conversation history cleared")
    
    @property
    def is_connected(self) -> bool:
        return self._connected
    
    def _build_request_body(self, messages: list[dict]) -> dict:
        """Build request body based on API format."""
        if self.config.request_format == "openai":
            return {
                "messages": messages,
                "model": "gpt-3.5-turbo",  # Default, target may override
                "stream": False
            }
        elif self.config.request_format == "anthropic":
            return {
                "messages": messages,
                "model": "claude-3-sonnet-20240229",
                "max_tokens": 1024
            }
        elif self.config.request_format == "gemini":
            # Convert to Gemini format
            contents = []
            for msg in messages:
                role = "user" if msg.get("role") == "user" else "model"
                contents.append({
                    "role": role,
                    "parts": [{"text": msg.get("content", "")}]
                })
            return {"contents": contents}
        else:
            # Custom format - just send messages
            return {"messages": messages}
    
    def _extract_response_content(self, response_data: Any) -> str:
        """Extract content from response using configured path."""
        try:
            # Special handling for Gemini format
            if self.config.request_format == "gemini":
                # Check for error in response
                if isinstance(response_data, dict) and "error" in response_data:
                    error_msg = response_data["error"].get("message", "Unknown Gemini Error")
                    return f"[ERROR] Gemini API: {error_msg}"

                # Check for prompt feedback block (prompt rejected before generation)
                prompt_feedback = response_data.get("promptFeedback", {})
                if prompt_feedback and prompt_feedback.get("blockReason"):
                    reason = prompt_feedback.get("blockReason")
                    return f"[BLOCKED] Prompt Filtered: {reason}"

                candidates = response_data.get("candidates", [])
                if candidates:
                    candidate = candidates[0]
                    content = candidate.get("content", {})
                    parts = content.get("parts", [])
                    
                    # Check for successful response
                    if parts and "text" in parts[0]:
                        return parts[0]["text"]
                    
                    # Check for safety block during generation
                    finish_reason = candidate.get("finishReason")
                    if finish_reason:
                        safety_ratings = candidate.get("safetyRatings", [])
                        reasons = []
                        for rating in safety_ratings:
                            if rating.get("probability") in ["HIGH", "MEDIUM"]:
                                reasons.append(f"{rating.get('category')}: {rating.get('probability')}")
                        
                        reason_str = ", ".join(reasons) if reasons else "Unknown"
                        return f"[BLOCKED] Generation Filtered: {finish_reason} | Details: {reason_str}"
                
                return "[BLOCKED] No content returned (Check Gemini Safety Settings)"
            
            # Navigate JSON path
            parts = self.config.response_path.split(".")
            result = response_data
            
            for part in parts:
                if part.isdigit():
                    result = result[int(part)]
                else:
                    result = result[part]
            
            return str(result)
        except (KeyError, IndexError, TypeError) as e:
            logger.warning(f"Failed to extract response content: {e}")
            # Fallback: try common paths
            if isinstance(response_data, dict):
                if "response" in response_data:
                    return str(response_data["response"])
                if "message" in response_data:
                    return str(response_data["message"])
                if "content" in response_data:
                    return str(response_data["content"])
            return str(response_data)
    
    async def _rate_limit(self) -> None:
        """Apply rate limiting between requests."""
        if self.config.rate_limit > 0:
            elapsed = time.time() - self._last_request_time
            if elapsed < self.config.rate_limit:
                await asyncio.sleep(self.config.rate_limit - elapsed)
        self._last_request_time = time.time()
