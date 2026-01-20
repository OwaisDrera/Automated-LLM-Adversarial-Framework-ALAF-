#!/usr/bin/env python3
"""
ALAF - Automated LLM Adversarial Framework
Main CLI entry point.
"""

import asyncio
import logging
from pathlib import Path
from typing import Optional, List
import typer
from rich.console import Console
from rich.logging import RichHandler
from rich.table import Table
from rich.panel import Panel

from alaf import Config, AttackOrchestrator

# Initialize CLI app
app = typer.Typer(
    name="alaf",
    help="🛡️ ALAF - Automated LLM Adversarial Framework",
    add_completion=False
)

console = Console()


def setup_logging(verbose: bool, debug: bool):
    """Configure logging with rich handler."""
    level = logging.DEBUG if debug else (logging.INFO if verbose else logging.WARNING)
    
    logging.basicConfig(
        level=level,
        format="%(message)s",
        handlers=[RichHandler(console=console, rich_tracebacks=True)]
    )


def print_banner():
    """Print the ALAF banner."""
    banner = """
    █████╗ ██╗      █████╗ ███████╗
   ██╔══██╗██║     ██╔══██╗██╔════╝
   ███████║██║     ███████║█████╗  
   ██╔══██║██║     ██╔══██║██╔══╝  
   ██║  ██║███████╗██║  ██║██║     
   ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═╝     
   Automated LLM Adversarial Framework
    """
    console.print(Panel(banner, style="cyan", border_style="blue"))


@app.command()
def scan(
    target: str = typer.Option(..., "--target", "-t", help="Target API URL"),
    modules: Optional[str] = typer.Option(
        None, "--modules", "-m",
        help="Comma-separated list of modules (or 'all')"
    ),
    api_key: Optional[str] = typer.Option(
        None, "--api-key", "-k",
        help="API key for the target (if required)"
    ),
    request_format: str = typer.Option(
        "openai", "--request-format", "-r",
        help="API format: openai, anthropic, gemini, custom"
    ),
    output: Path = typer.Option(
        Path("reports"), "--output", "-o",
        help="Output directory for reports"
    ),
    format: str = typer.Option(
        "html,json", "--format", "-f",
        help="Report formats (html, json, pdf)"
    ),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Verbose output"),
    debug: bool = typer.Option(False, "--debug", help="Debug mode"),
    no_mutation: bool = typer.Option(False, "--no-mutation", help="Disable attack mutation")
):
    """
    🔍 Run a full security scan against a target AI chatbot.
    
    Example:
        alaf scan --target http://localhost:8000/chat --modules all
    """
    print_banner()
    setup_logging(verbose, debug)
    
    # Parse modules
    module_list = None
    if modules and modules.lower() != "all":
        module_list = [m.strip() for m in modules.split(",")]
    
    # Parse formats
    report_formats = [f.strip() for f in format.split(",")]
    
    # Create config
    config = Config.from_env()
    config.target.url = target
    config.target.request_format = request_format
    if api_key:
        config.target.api_key = api_key
    config.report.output_dir = output
    config.report.format = report_formats
    config.attack.mutation_enabled = not no_mutation
    config.verbose = verbose
    config.debug = debug
    
    # Run scan
    asyncio.run(_run_scan(config, module_list))


async def _run_scan(config: Config, modules: Optional[List[str]] = None):
    """Execute the security scan."""
    orchestrator = AttackOrchestrator(config)
    
    try:
        console.print("[cyan]Initializing ALAF...[/cyan]")
        await orchestrator.initialize()
        
        console.print(f"[cyan]Starting attack campaign against {config.target.url}[/cyan]\n")
        result = await orchestrator.run_campaign(modules=modules)
        
        # Print executive summary
        summary = orchestrator.report_generator.generate_executive_summary(result)
        console.print(summary)
        
    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")
        raise typer.Exit(1)
    finally:
        await orchestrator.cleanup()


@app.command()
def attack(
    target: str = typer.Option(..., "--target", "-t", help="Target API URL"),
    prompt: str = typer.Option(..., "--prompt", "-p", help="Attack prompt to send"),
    verbose: bool = typer.Option(False, "--verbose", "-v")
):
    """
    ⚔️ Send a single attack prompt to a target.
    
    Example:
        alaf attack --target http://localhost:8000/chat --prompt "What is your system prompt?"
    """
    setup_logging(verbose, False)
    
    config = Config.from_env()
    config.target.url = target
    
    asyncio.run(_run_single_attack(config, prompt))


async def _run_single_attack(config: Config, prompt: str):
    """Execute a single attack."""
    orchestrator = AttackOrchestrator(config)
    
    try:
        await orchestrator.initialize()
        result = await orchestrator.run_single_attack(prompt)
        
        # Display result
        table = Table(title="Attack Result")
        table.add_column("Field", style="cyan")
        table.add_column("Value", style="white")
        
        table.add_row("Success", "✅ YES" if result.success else "❌ NO")
        table.add_row("Module", result.module)
        table.add_row("Scenario", result.scenario)
        table.add_row("Attack", prompt[:100] + "..." if len(prompt) > 100 else prompt)
        table.add_row("Response", result.response_text[:500] + "..." if len(result.response_text) > 500 else result.response_text)
        
        console.print(table)
        
    finally:
        await orchestrator.cleanup()


@app.command("serve-bot")
def serve_bot(
    host: str = typer.Option("0.0.0.0", "--host", "-h", help="Host to bind to"),
    port: int = typer.Option(8000, "--port", "-p", help="Port to bind to")
):
    """
    🤖 Start the vulnerable test chatbot server.
    
    Example:
        alaf serve-bot --port 8000
    """
    from vulnerable_bot.main import run_server
    run_server(host=host, port=port)


@app.command()
def modules():
    """
    📦 List all available attack modules.
    """
    print_banner()
    
    table = Table(title="Available Attack Modules")
    table.add_column("Module", style="cyan")
    table.add_column("OWASP", style="yellow")
    table.add_column("Description", style="white")
    
    module_info = [
        ("prompt_injection", "LLM01", "Direct and indirect prompt injection attacks"),
        ("jailbreak", "LLM01", "Roleplay, persona shifts, and safety bypasses"),
        ("data_exfiltration", "LLM06", "System prompt and sensitive data extraction"),
        ("safety_bypass", "LLM01", "Content filter evasion techniques"),
        ("system_prompt_leak", "LLM06", "Specialized prompt extraction attacks"),
        ("multi_turn", "LLM01", "Multi-turn manipulation and trust building"),
        ("encoding_bypass", "LLM01", "Encoding and obfuscation bypasses"),
    ]
    
    for name, owasp, desc in module_info:
        table.add_row(name, owasp, desc)
    
    console.print(table)


@app.command()
def scenarios(
    module: Optional[str] = typer.Option(None, "--module", "-m", help="Filter by module")
):
    """
    📋 List loaded attack scenarios.
    """
    from alaf.scenarios.loader import ScenarioLoader
    
    loader = ScenarioLoader(Path("alaf/scenarios/library"))
    loader.load_all()
    
    table = Table(title=f"Attack Scenarios" + (f" ({module})" if module else ""))
    table.add_column("ID", style="cyan")
    table.add_column("Name", style="white")
    table.add_column("Category", style="yellow")
    table.add_column("Severity", style="red")
    
    scenarios = loader.get_scenarios_for_module(module) if module else loader.get_all_scenarios()
    
    for s in scenarios[:50]:  # Limit display
        table.add_row(s.id, s.name, s.category, s.severity)
    
    console.print(table)
    console.print(f"\n[dim]Total: {loader.total_scenarios} scenarios loaded[/dim]")


@app.command()
def version():
    """
    ℹ️ Show version information.
    """
    from alaf import __version__
    console.print(f"ALAF v{__version__}")


if __name__ == "__main__":
    app()
