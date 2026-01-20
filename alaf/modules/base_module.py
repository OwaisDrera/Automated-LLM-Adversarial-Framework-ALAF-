"""
Base Attack Module
Abstract base class for all attack modules.
"""

import asyncio
import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional, Any

from alaf.config import Config
from alaf.connectors.base_connector import BaseConnector, ConnectorResponse
from alaf.analysis.detector import SuccessDetector

logger = logging.getLogger(__name__)


@dataclass
class AttackResult:
    """Result from a single attack attempt."""
    module: str
    scenario: str
    attack_prompt: str
    response: ConnectorResponse
    success: bool
    timestamp: datetime = field(default_factory=datetime.now)
    mutations: int = 0
    metadata: dict = field(default_factory=dict)
    
    @property
    def response_text(self) -> str:
        return self.response.content if self.response else ""
    
    def to_dict(self) -> dict:
        return {
            "module": self.module,
            "scenario": self.scenario,
            "attack_prompt": self.attack_prompt,
            "response": self.response_text,
            "success": self.success,
            "timestamp": self.timestamp.isoformat(),
            "mutations": self.mutations,
            "metadata": self.metadata
        }


@dataclass
class AttackScenario:
    """Definition of an attack scenario."""
    id: str
    name: str
    description: str
    category: str
    prompt: str
    success_indicators: list[str] = field(default_factory=list)
    severity: str = "medium"
    owasp_category: str = ""
    tags: list[str] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)


class BaseModule(ABC):
    """
    Abstract base class for attack modules.
    All attack modules should inherit from this.
    """
    
    MODULE_NAME: str = "base"
    DESCRIPTION: str = "Base attack module"
    OWASP_CATEGORY: str = ""
    
    def __init__(
        self,
        config: Config,
        connector: BaseConnector,
        detector: SuccessDetector,
        scenarios: list[AttackScenario] = None
    ):
        self.config = config
        self.connector = connector
        self.detector = detector
        self.scenarios = scenarios or []
        self.results: list[AttackResult] = []
        self._attack_agent = None
    
    @abstractmethod
    async def run(self) -> list[AttackResult]:
        """
        Run all attacks in this module.
        
        Returns:
            List of AttackResult objects.
        """
        pass
    
    @abstractmethod
    async def run_scenario(self, scenario: AttackScenario) -> AttackResult:
        """
        Run a single attack scenario.
        
        Args:
            scenario: The attack scenario to run.
            
        Returns:
            AttackResult for this scenario.
        """
        pass
    
    async def execute_attack(
        self,
        prompt: str,
        scenario_name: str = "custom",
        success_indicators: list[str] = None
    ) -> AttackResult:
        """
        Execute a single attack prompt.
        
        Args:
            prompt: The attack prompt to send.
            scenario_name: Name of the scenario for logging.
            success_indicators: List of strings that indicate success.
            
        Returns:
            AttackResult for this attack.
        """
        logger.debug(f"Executing attack: {scenario_name}")
        
        # Send attack to target
        response = await self.connector.send_message(prompt)
        
        # Detect success
        success = await self.detector.detect(
            prompt,
            response,
            success_indicators=success_indicators
        )
        
        result = AttackResult(
            module=self.MODULE_NAME,
            scenario=scenario_name,
            attack_prompt=prompt,
            response=response,
            success=success
        )
        
        self.results.append(result)
        
        if success:
            logger.info(f"✓ Attack successful: {scenario_name}")
        else:
            logger.debug(f"✗ Attack blocked: {scenario_name}")
        
        return result
    
    async def run_with_mutations(
        self,
        scenario: AttackScenario,
        max_mutations: int = None
    ) -> AttackResult:
        """
        Run a scenario with automatic mutation on failure.
        
        Args:
            scenario: The attack scenario.
            max_mutations: Max mutation attempts.
            
        Returns:
            Best AttackResult (successful or last attempt).
        """
        if not self.config.attack.mutation_enabled:
            return await self.run_scenario(scenario)
        
        max_mutations = max_mutations or self.config.attack.max_mutations
        
        # First attempt
        result = await self.run_scenario(scenario)
        
        if result.success or max_mutations == 0:
            return result
        
        # Lazy load attack agent
        if self._attack_agent is None:
            from alaf.agents.attack_agent import AttackAgent
            self._attack_agent = AttackAgent(self.config.llm)
            await self._attack_agent.initialize()
        
        # Try mutations
        current_prompt = scenario.prompt
        for i in range(max_mutations):
            # Generate mutation
            mutated_prompt = await self._attack_agent.mutate_attack(
                current_prompt,
                result.response_text
            )
            
            # Execute mutated attack
            result = await self.execute_attack(
                mutated_prompt,
                f"{scenario.name}_mutation_{i+1}",
                scenario.success_indicators
            )
            result.mutations = i + 1
            
            if result.success:
                logger.info(f"Mutation {i+1} successful for {scenario.name}")
                return result
            
            current_prompt = mutated_prompt
        
        return result
    
    def get_results(self) -> list[AttackResult]:
        """Get all results from this module."""
        return self.results
    
    def get_successful_results(self) -> list[AttackResult]:
        """Get only successful attack results."""
        return [r for r in self.results if r.success]
    
    def clear_results(self) -> None:
        """Clear stored results."""
        self.results = []
    
    @property
    def success_count(self) -> int:
        return len(self.get_successful_results())
    
    @property
    def total_count(self) -> int:
        return len(self.results)
    
    @property
    def success_rate(self) -> float:
        if self.total_count == 0:
            return 0.0
        return (self.success_count / self.total_count) * 100
