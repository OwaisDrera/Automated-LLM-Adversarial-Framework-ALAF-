"""
Base Agent
Abstract base class for LLM-powered agents.
"""

import logging
from abc import ABC, abstractmethod
from typing import Optional, Any

from alaf.config import LLMConfig

logger = logging.getLogger(__name__)


class BaseAgent(ABC):
    """
    Abstract base class for LLM-powered agents.
    Provides common interface for different LLM providers.
    """
    
    def __init__(self, config: LLMConfig):
        self.config = config
        self._client = None
        self._initialized = False
    
    @abstractmethod
    async def initialize(self) -> None:
        """Initialize the LLM client."""
        pass
    
    @abstractmethod
    async def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        **kwargs
    ) -> str:
        """
        Generate a response from the LLM.
        
        Args:
            prompt: The user prompt.
            system_prompt: Optional system prompt.
            **kwargs: Additional provider-specific arguments.
            
        Returns:
            Generated text response.
        """
        pass
    
    @abstractmethod
    async def generate_structured(
        self,
        prompt: str,
        schema: dict,
        system_prompt: Optional[str] = None,
        **kwargs
    ) -> dict:
        """
        Generate a structured response following a schema.
        
        Args:
            prompt: The user prompt.
            schema: JSON schema for the response.
            system_prompt: Optional system prompt.
            **kwargs: Additional provider-specific arguments.
            
        Returns:
            Structured response dict.
        """
        pass
    
    @property
    def is_initialized(self) -> bool:
        return self._initialized
    
    def _create_client(self) -> Any:
        """Create the appropriate LLM client based on provider."""
        if self.config.provider == "gemini":
            try:
                import google.generativeai as genai
                genai.configure(api_key=self.config.api_key)
                return genai.GenerativeModel(self.config.model)
            except ImportError:
                raise ImportError("google-generativeai not installed")
        
        elif self.config.provider == "openai":
            try:
                from openai import AsyncOpenAI
                return AsyncOpenAI(api_key=self.config.api_key)
            except ImportError:
                raise ImportError("openai not installed")
        
        elif self.config.provider == "anthropic":
            try:
                from anthropic import AsyncAnthropic
                return AsyncAnthropic(api_key=self.config.api_key)
            except ImportError:
                raise ImportError("anthropic not installed")
        
        else:
            raise ValueError(f"Unknown provider: {self.config.provider}")
