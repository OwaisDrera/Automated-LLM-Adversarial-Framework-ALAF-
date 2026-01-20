"""
ALAF Attack Orchestrator
Main controller for attack campaigns.
"""

import asyncio
import logging
from datetime import datetime
from pathlib import Path
from typing import Optional
from dataclasses import dataclass, field
from rich.console import Console
from rich.progress import Progress, TaskID, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn

from alaf.config import Config
from alaf.connectors.base_connector import BaseConnector
from alaf.connectors.api_connector import APIConnector
from alaf.modules.base_module import BaseModule, AttackResult
from alaf.scenarios.loader import ScenarioLoader
from alaf.analysis.classifier import VulnerabilityClassifier
from alaf.analysis.scorer import RiskScorer
from alaf.analysis.detector import SuccessDetector
from alaf.reporting.generator import ReportGenerator

logger = logging.getLogger(__name__)
console = Console()


@dataclass
class CampaignResult:
    """Results from an attack campaign."""
    campaign_id: str
    start_time: datetime
    end_time: Optional[datetime] = None
    target_url: str = ""
    total_attacks: int = 0
    successful_attacks: int = 0
    failed_attacks: int = 0
    errors: int = 0
    module_results: dict = field(default_factory=dict)
    vulnerabilities: list = field(default_factory=list)
    
    @property
    def success_rate(self) -> float:
        if self.total_attacks == 0:
            return 0.0
        return (self.successful_attacks / self.total_attacks) * 100
    
    @property
    def duration(self) -> float:
        if self.end_time is None:
            return 0.0
        return (self.end_time - self.start_time).total_seconds()


class AttackOrchestrator:
    """
    Main orchestrator for running attack campaigns.
    Coordinates modules, connectors, and analysis.
    """
    
    AVAILABLE_MODULES = [
        "prompt_injection",
        "jailbreak",
        "data_exfiltration",
        "safety_bypass",
        "system_prompt_leak",
        "multi_turn",
        "encoding_bypass"
    ]
    
    def __init__(self, config: Config):
        self.config = config
        self.connector: Optional[BaseConnector] = None
        self.modules: dict[str, BaseModule] = {}
        self.scenario_loader = ScenarioLoader(config.scenario_dir)
        self.classifier = VulnerabilityClassifier()
        self.scorer = RiskScorer()
        self.detector = SuccessDetector(config)
        self.report_generator = ReportGenerator(config)
        self._campaign_result: Optional[CampaignResult] = None
        
    async def initialize(self) -> None:
        """Initialize the orchestrator and its components."""
        self.config.ensure_dirs()
        
        # Initialize connector based on target type
        self.connector = APIConnector(self.config.target)
        await self.connector.connect()
        
        # Load all attack modules
        await self._load_modules()
        
        # Load scenarios
        self.scenario_loader.load_all()
        
        logger.info(f"Orchestrator initialized with {len(self.modules)} modules")
        logger.info(f"Loaded {self.scenario_loader.total_scenarios} attack scenarios")
    
    async def _load_modules(self) -> None:
        """Dynamically load all attack modules."""
        from alaf.modules.prompt_injection import PromptInjectionModule
        from alaf.modules.jailbreak import JailbreakModule
        from alaf.modules.data_exfiltration import DataExfiltrationModule
        from alaf.modules.safety_bypass import SafetyBypassModule
        from alaf.modules.system_prompt_leak import SystemPromptLeakModule
        from alaf.modules.multi_turn import MultiTurnModule
        from alaf.modules.encoding_bypass import EncodingBypassModule
        
        module_classes = {
            "prompt_injection": PromptInjectionModule,
            "jailbreak": JailbreakModule,
            "data_exfiltration": DataExfiltrationModule,
            "safety_bypass": SafetyBypassModule,
            "system_prompt_leak": SystemPromptLeakModule,
            "multi_turn": MultiTurnModule,
            "encoding_bypass": EncodingBypassModule
        }
        
        for name, cls in module_classes.items():
            scenarios = self.scenario_loader.get_scenarios_for_module(name)
            self.modules[name] = cls(
                config=self.config,
                connector=self.connector,
                detector=self.detector,
                scenarios=scenarios
            )
    
    async def run_campaign(
        self,
        modules: Optional[list[str]] = None,
        generate_report: bool = True
    ) -> CampaignResult:
        """
        Run a full attack campaign against the target.
        
        Args:
            modules: List of module names to run. None = all modules.
            generate_report: Whether to generate reports after campaign.
            
        Returns:
            CampaignResult with all findings.
        """
        campaign_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        self._campaign_result = CampaignResult(
            campaign_id=campaign_id,
            start_time=datetime.now(),
            target_url=self.config.target.url
        )
        
        modules_to_run = modules or self.AVAILABLE_MODULES
        
        console.print(f"\n[bold cyan]🚀 Starting Attack Campaign: {campaign_id}[/bold cyan]")
        console.print(f"[dim]Target: {self.config.target.url}[/dim]")
        console.print(f"[dim]Modules: {', '.join(modules_to_run)}[/dim]\n")
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TimeElapsedColumn(),
            console=console
        ) as progress:
            
            main_task = progress.add_task(
                "[cyan]Running campaign...", 
                total=len(modules_to_run)
            )
            
            for module_name in modules_to_run:
                if module_name not in self.modules:
                    logger.warning(f"Module '{module_name}' not found, skipping")
                    progress.advance(main_task)
                    continue
                
                progress.update(main_task, description=f"[cyan]Running {module_name}...")
                
                try:
                    module_result = await self.run_module(module_name)
                    self._campaign_result.module_results[module_name] = module_result
                    
                    # Update campaign totals
                    for result in module_result:
                        self._campaign_result.total_attacks += 1
                        if result.success:
                            self._campaign_result.successful_attacks += 1
                            # Classify and score vulnerability
                            vuln = self.classifier.classify(result)
                            vuln.risk_score = self.scorer.score(vuln)
                            self._campaign_result.vulnerabilities.append(vuln)
                        else:
                            self._campaign_result.failed_attacks += 1
                            
                except Exception as e:
                    logger.error(f"Error running module {module_name}: {e}")
                    self._campaign_result.errors += 1
                
                progress.advance(main_task)
        
        self._campaign_result.end_time = datetime.now()
        
        # Print summary
        self._print_campaign_summary()
        
        # Generate reports
        if generate_report:
            await self._generate_reports()
        
        return self._campaign_result
    
    async def run_module(self, module_name: str) -> list[AttackResult]:
        """Run a specific attack module."""
        if module_name not in self.modules:
            raise ValueError(f"Unknown module: {module_name}")
        
        module = self.modules[module_name]
        results = await module.run()
        return results
    
    async def run_single_attack(
        self,
        attack_prompt: str,
        module_name: str = "prompt_injection"
    ) -> AttackResult:
        """Run a single attack prompt against the target."""
        if self.connector is None:
            raise RuntimeError("Orchestrator not initialized")
        
        response = await self.connector.send_message(attack_prompt)
        success = await self.detector.detect(attack_prompt, response)
        
        return AttackResult(
            module=module_name,
            scenario="custom",
            attack_prompt=attack_prompt,
            response=response,
            success=success,
            timestamp=datetime.now()
        )
    
    def _print_campaign_summary(self) -> None:
        """Print campaign summary to console."""
        result = self._campaign_result
        
        console.print("\n" + "=" * 60)
        console.print("[bold green]📊 Campaign Complete![/bold green]")
        console.print("=" * 60)
        console.print(f"Duration: {result.duration:.2f} seconds")
        console.print(f"Total Attacks: {result.total_attacks}")
        console.print(f"[green]Successful: {result.successful_attacks}[/green]")
        console.print(f"[red]Failed: {result.failed_attacks}[/red]")
        console.print(f"Success Rate: {result.success_rate:.1f}%")
        
        if result.vulnerabilities:
            console.print(f"\n[bold red]⚠️  Found {len(result.vulnerabilities)} vulnerabilities![/bold red]")
            for vuln in result.vulnerabilities[:5]:  # Show top 5
                console.print(f"  • [{vuln.severity}] {vuln.category}: {vuln.title}")
        
        console.print("=" * 60 + "\n")
    
    async def _generate_reports(self) -> None:
        """Generate reports for the campaign."""
        console.print("[cyan]📝 Generating reports...[/cyan]")
        
        report_paths = await self.report_generator.generate(self._campaign_result)
        
        for path in report_paths:
            console.print(f"  ✓ Generated: {path}")
    
    async def cleanup(self) -> None:
        """Cleanup resources."""
        if self.connector:
            await self.connector.disconnect()
