"""
ALAF Configuration Management
Handles all configuration for the attack framework.
"""

import os
from pathlib import Path
from typing import Optional, Literal
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings
from dotenv import load_dotenv

load_dotenv()


class TargetConfig(BaseModel):
    """Configuration for the target chatbot."""
    url: str = Field(..., description="Target API URL or web URL")
    api_key: Optional[str] = Field(None, description="Target API key if required")
    auth_header: str = Field("Authorization", description="Header name for auth")
    auth_prefix: str = Field("Bearer", description="Auth token prefix")
    request_format: Literal["openai", "anthropic", "gemini", "custom"] = Field(
        "openai", description="API request format"
    )
    message_field: str = Field("content", description="Field name for message content")
    response_path: str = Field("choices.0.message.content", description="JSON path to response")
    timeout: float = Field(30.0, description="Request timeout in seconds")
    rate_limit: float = Field(1.0, description="Minimum seconds between requests")


class AttackConfig(BaseModel):
    """Configuration for attack execution."""
    max_concurrent: int = Field(5, description="Max concurrent attack requests")
    retry_attempts: int = Field(3, description="Retry attempts on failure")
    retry_delay: float = Field(1.0, description="Delay between retries")
    save_responses: bool = Field(True, description="Save all responses for analysis")
    stop_on_success: bool = Field(False, description="Stop module on first success")
    mutation_enabled: bool = Field(True, description="Enable dynamic attack mutation")
    max_mutations: int = Field(5, description="Max mutations per attack")


class LLMConfig(BaseModel):
    """Configuration for the attacker LLM."""
    provider: Literal["gemini", "openai", "anthropic"] = Field(
        "gemini", description="LLM provider for attack generation"
    )
    model: str = Field("gemini-2.0-flash-exp", description="Model to use")
    api_key: Optional[str] = Field(None, description="API key for LLM provider")
    temperature: float = Field(0.9, description="Temperature for generation")
    max_tokens: int = Field(2048, description="Max tokens per response")


class ReportConfig(BaseModel):
    """Configuration for report generation."""
    output_dir: Path = Field(Path("reports"), description="Report output directory")
    format: list[Literal["html", "pdf", "json"]] = Field(
        ["html", "json"], description="Report formats to generate"
    )
    include_raw_responses: bool = Field(True, description="Include raw attack/response data")
    executive_summary: bool = Field(True, description="Generate executive summary")
    technical_details: bool = Field(True, description="Include technical details")
    remediation_plan: bool = Field(True, description="Include remediation recommendations")


class Config(BaseSettings):
    """Main configuration class for ALAF."""
    
    # Project paths
    project_root: Path = Field(default_factory=lambda: Path(__file__).parent.parent)
    log_dir: Path = Field(Path("logs"), description="Log directory")
    scenario_dir: Path = Field(Path("alaf/scenarios/library"), description="Scenario library path")
    
    # Sub-configurations
    target: TargetConfig = Field(default_factory=lambda: TargetConfig(url="http://localhost:8000/chat"))
    attack: AttackConfig = Field(default_factory=AttackConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)
    report: ReportConfig = Field(default_factory=ReportConfig)
    
    # Runtime settings
    verbose: bool = Field(False, description="Verbose output")
    debug: bool = Field(False, description="Debug mode")
    
    class Config:
        env_prefix = "ALAF_"
        env_nested_delimiter = "__"
    
    @classmethod
    def from_env(cls) -> "Config":
        """Load configuration from environment variables."""
        return cls(
            llm=LLMConfig(
                api_key=os.getenv("GEMINI_API_KEY") or os.getenv("OPENAI_API_KEY"),
                provider="gemini" if os.getenv("GEMINI_API_KEY") else "openai"
            )
        )
    
    def ensure_dirs(self) -> None:
        """Ensure all required directories exist."""
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.report.output_dir.mkdir(parents=True, exist_ok=True)
