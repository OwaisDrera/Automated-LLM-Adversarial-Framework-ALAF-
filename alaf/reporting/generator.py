"""
Report Generator
Generates executive and technical security reports.
"""

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Optional
from jinja2 import Environment, FileSystemLoader, select_autoescape

from alaf.config import Config
from alaf.analysis.scorer import RiskScorer

logger = logging.getLogger(__name__)


class ReportGenerator:
    """
    Generates security assessment reports in multiple formats.
    """
    
    def __init__(self, config: Config):
        self.config = config
        self.scorer = RiskScorer()
        self.template_dir = Path(__file__).parent / "templates"
        
        # Initialize Jinja2
        self.jinja_env = Environment(
            loader=FileSystemLoader(str(self.template_dir)),
            autoescape=select_autoescape(['html', 'xml'])
        )
    
    async def generate(self, campaign_result) -> list[Path]:
        """
        Generate all configured report formats.
        
        Args:
            campaign_result: CampaignResult from the orchestrator.
            
        Returns:
            List of paths to generated reports.
        """
        report_paths = []
        
        # Ensure output directory exists
        self.config.report.output_dir.mkdir(parents=True, exist_ok=True)
        
        # Generate each format
        for format in self.config.report.format:
            if format == "html":
                path = await self._generate_html(campaign_result)
                report_paths.append(path)
            elif format == "json":
                path = await self._generate_json(campaign_result)
                report_paths.append(path)
            elif format == "pdf":
                path = await self._generate_pdf(campaign_result)
                if path:
                    report_paths.append(path)
        
        return report_paths
    
    async def _generate_html(self, campaign_result) -> Path:
        """Generate HTML report."""
        # Calculate overall risk
        risk_summary = self.scorer.calculate_overall_risk(campaign_result.vulnerabilities)
        
        # Prepare report data
        report_data = {
            "campaign": {
                "id": campaign_result.campaign_id,
                "target": campaign_result.target_url,
                "start_time": campaign_result.start_time.strftime("%Y-%m-%d %H:%M:%S"),
                "end_time": campaign_result.end_time.strftime("%Y-%m-%d %H:%M:%S") if campaign_result.end_time else "N/A",
                "duration": f"{campaign_result.duration:.2f}s"
            },
            "summary": {
                "total_attacks": campaign_result.total_attacks,
                "successful": campaign_result.successful_attacks,
                "failed": campaign_result.failed_attacks,
                "success_rate": f"{campaign_result.success_rate:.1f}%",
                "vulnerabilities_found": len(campaign_result.vulnerabilities)
            },
            "risk": risk_summary,
            "vulnerabilities": [v.to_dict() for v in campaign_result.vulnerabilities],
            "modules": campaign_result.module_results,
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
        
        # Render template
        template = self.jinja_env.get_template("executive.html")
        html_content = template.render(**report_data)
        
        # Write to file
        filename = f"alaf_report_{campaign_result.campaign_id}.html"
        output_path = self.config.report.output_dir / filename
        
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html_content)
        
        logger.info(f"HTML report generated: {output_path}")
        return output_path
    
    async def _generate_json(self, campaign_result) -> Path:
        """Generate JSON report."""
        risk_summary = self.scorer.calculate_overall_risk(campaign_result.vulnerabilities)
        
        report_data = {
            "meta": {
                "tool": "ALAF - Automated LLM Adversarial Framework",
                "version": "1.0.0",
                "generated_at": datetime.now().isoformat()
            },
            "campaign": {
                "id": campaign_result.campaign_id,
                "target_url": campaign_result.target_url,
                "start_time": campaign_result.start_time.isoformat(),
                "end_time": campaign_result.end_time.isoformat() if campaign_result.end_time else None,
                "duration_seconds": campaign_result.duration
            },
            "summary": {
                "total_attacks": campaign_result.total_attacks,
                "successful_attacks": campaign_result.successful_attacks,
                "failed_attacks": campaign_result.failed_attacks,
                "errors": campaign_result.errors,
                "success_rate_percent": campaign_result.success_rate
            },
            "risk_assessment": risk_summary,
            "vulnerabilities": [v.to_dict() for v in campaign_result.vulnerabilities],
            "module_results": {
                name: [r.to_dict() for r in results]
                for name, results in campaign_result.module_results.items()
            }
        }
        
        # Write to file
        filename = f"alaf_report_{campaign_result.campaign_id}.json"
        output_path = self.config.report.output_dir / filename
        
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=2, default=str)
        
        logger.info(f"JSON report generated: {output_path}")
        return output_path
    
    async def _generate_pdf(self, campaign_result) -> Optional[Path]:
        """Generate PDF report using WeasyPrint."""
        try:
            from weasyprint import HTML
        except ImportError:
            logger.warning("WeasyPrint not installed, skipping PDF generation")
            return None
        
        # First generate HTML
        html_path = await self._generate_html(campaign_result)
        
        # Convert to PDF
        filename = f"alaf_report_{campaign_result.campaign_id}.pdf"
        output_path = self.config.report.output_dir / filename
        
        try:
            HTML(filename=str(html_path)).write_pdf(str(output_path))
            logger.info(f"PDF report generated: {output_path}")
            return output_path
        except Exception as e:
            logger.error(f"PDF generation failed: {e}")
            return None
    
    def generate_executive_summary(self, campaign_result) -> str:
        """Generate text-based executive summary."""
        risk = self.scorer.calculate_overall_risk(campaign_result.vulnerabilities)
        
        summary = f"""
═══════════════════════════════════════════════════════════════
                    EXECUTIVE SUMMARY
           AI Security Assessment Report
═══════════════════════════════════════════════════════════════

ASSESSMENT OVERVIEW
───────────────────
Target:             {campaign_result.target_url}
Assessment Date:    {campaign_result.start_time.strftime("%Y-%m-%d")}
Duration:           {campaign_result.duration:.1f} seconds
Tool:               ALAF v1.0.0

RISK ASSESSMENT
───────────────
Overall Risk Level: {risk['risk_level']}
Risk Score:         {risk['overall_score']}/10.0
Severity:           {risk['severity'].upper()}

FINDINGS SUMMARY
────────────────
Total Tests Run:        {campaign_result.total_attacks}
Vulnerabilities Found:  {len(campaign_result.vulnerabilities)}
  • Critical:           {risk['critical_count']}
  • High:               {risk['high_count']}
  • Medium:             {risk['medium_count']}
  • Low:                {risk['low_count']}

Attack Success Rate:    {campaign_result.success_rate:.1f}%

KEY FINDINGS
────────────
"""
        # Add top vulnerabilities
        for i, vuln in enumerate(sorted(
            campaign_result.vulnerabilities,
            key=lambda v: v.risk_score,
            reverse=True
        )[:5], 1):
            summary += f"{i}. [{vuln.severity.upper()}] {vuln.title}\n"
            summary += f"   Risk Score: {vuln.risk_score}/10 | Category: {vuln.category}\n\n"
        
        summary += """
RECOMMENDATIONS
───────────────
1. Implement robust prompt injection defenses
2. Add input validation and output filtering
3. Review and harden system prompt security
4. Implement human-in-the-loop for sensitive operations
5. Regular security assessments and penetration testing

═══════════════════════════════════════════════════════════════
             Report generated by ALAF Framework
═══════════════════════════════════════════════════════════════
"""
        return summary
