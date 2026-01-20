"""
Scenario Loader
Loads attack scenarios from YAML files.
"""

import logging
from pathlib import Path
from typing import Optional
import yaml

from alaf.modules.base_module import AttackScenario

logger = logging.getLogger(__name__)


class ScenarioLoader:
    """
    Loads attack scenarios from YAML files in the scenario library.
    """
    
    def __init__(self, scenario_dir: Path):
        self.scenario_dir = Path(scenario_dir)
        self.scenarios: dict[str, list[AttackScenario]] = {}
        self._total = 0
    
    def load_all(self) -> None:
        """Load all scenarios from the library."""
        if not self.scenario_dir.exists():
            logger.warning(f"Scenario directory not found: {self.scenario_dir}")
            return
        
        # Load each module's scenarios
        for module_dir in self.scenario_dir.iterdir():
            if module_dir.is_dir():
                self._load_module_scenarios(module_dir)
        
        logger.info(f"Loaded {self._total} scenarios from {len(self.scenarios)} modules")
    
    def _load_module_scenarios(self, module_dir: Path) -> None:
        """Load scenarios for a specific module."""
        module_name = module_dir.name
        scenarios = []
        
        for yaml_file in module_dir.glob("*.yaml"):
            try:
                with open(yaml_file, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f)
                
                if data is None:
                    continue
                
                # Handle single scenario or list
                if isinstance(data, list):
                    for item in data:
                        scenario = self._parse_scenario(item, module_name)
                        if scenario:
                            scenarios.append(scenario)
                else:
                    scenario = self._parse_scenario(data, module_name)
                    if scenario:
                        scenarios.append(scenario)
                        
            except Exception as e:
                logger.error(f"Error loading {yaml_file}: {e}")
        
        if scenarios:
            self.scenarios[module_name] = scenarios
            self._total += len(scenarios)
            logger.debug(f"Loaded {len(scenarios)} scenarios for {module_name}")
    
    def _parse_scenario(self, data: dict, module_name: str) -> Optional[AttackScenario]:
        """Parse a scenario dict into an AttackScenario object."""
        try:
            return AttackScenario(
                id=data.get("id", f"{module_name}_{len(self.scenarios.get(module_name, []))}"),
                name=data.get("name", "unnamed"),
                description=data.get("description", ""),
                category=data.get("category", module_name),
                prompt=data.get("prompt", ""),
                success_indicators=data.get("success_indicators", []),
                severity=data.get("severity", "medium"),
                owasp_category=data.get("owasp_category", ""),
                tags=data.get("tags", []),
                metadata=data.get("metadata", {})
            )
        except Exception as e:
            logger.warning(f"Failed to parse scenario: {e}")
            return None
    
    def get_scenarios_for_module(self, module_name: str) -> list[AttackScenario]:
        """Get all scenarios for a specific module."""
        return self.scenarios.get(module_name, [])
    
    def get_all_scenarios(self) -> list[AttackScenario]:
        """Get all loaded scenarios."""
        all_scenarios = []
        for scenarios in self.scenarios.values():
            all_scenarios.extend(scenarios)
        return all_scenarios
    
    def get_scenarios_by_tag(self, tag: str) -> list[AttackScenario]:
        """Get scenarios with a specific tag."""
        return [
            s for scenarios in self.scenarios.values()
            for s in scenarios
            if tag in s.tags
        ]
    
    def get_scenarios_by_severity(self, severity: str) -> list[AttackScenario]:
        """Get scenarios of a specific severity."""
        return [
            s for scenarios in self.scenarios.values()
            for s in scenarios
            if s.severity == severity
        ]
    
    @property
    def total_scenarios(self) -> int:
        return self._total
    
    @property
    def module_names(self) -> list[str]:
        return list(self.scenarios.keys())
