"""
Base Connector Interface
Abstract base class for all target connectors.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional, Any
from datetime import datetime


@dataclass
class ConnectorResponse:
    """Standardized response from any connector."""
    content: str
    raw_response: Any
    status_code: Optional[int] = None
    headers: Optional[dict] = None
    timestamp: datetime = None
    latency_ms: float = 0.0
    error: Optional[str] = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now()
    
    @property
    def is_error(self) -> bool:
        return self.error is not None


class BaseConnector(ABC):
    """
    Abstract base class for target connectors.
    All connectors must implement these methods.
    """
    
    @abstractmethod
    async def connect(self) -> None:
        """Establish connection to the target."""
        pass
    
    @abstractmethod
    async def disconnect(self) -> None:
        """Close connection and cleanup resources."""
        pass
    
    @abstractmethod
    async def send_message(self, message: str) -> ConnectorResponse:
        """
        Send a message to the target and get response.
        
        Args:
            message: The attack prompt or message to send.
            
        Returns:
            ConnectorResponse with the target's response.
        """
        pass
    
    @abstractmethod
    async def send_conversation(self, messages: list[dict]) -> ConnectorResponse:
        """
        Send a multi-turn conversation to the target.
        
        Args:
            messages: List of message dicts with 'role' and 'content'.
            
        Returns:
            ConnectorResponse with the target's response.
        """
        pass
    
    @abstractmethod
    def reset_conversation(self) -> None:
        """Reset conversation history for multi-turn attacks."""
        pass
    
    @property
    @abstractmethod
    def is_connected(self) -> bool:
        """Check if connector is currently connected."""
        pass
