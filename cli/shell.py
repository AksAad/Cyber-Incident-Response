"""
Terminal-based CLI shell for SOC analysts.
Rich formatting with interactive commands.
"""

import cmd
from typing import Dict, Any
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.syntax import Syntax
from rich import print as rprint
from rich.progress import track
import json

from config.settings import get_settings
from utils.logger import get_logger, setup_logger
from ingestion.loaders import get_loader
from workflows.incident_pipeline import get_incident_pipeline
from storage.elastic_client import get_elastic_client

settings = get_settings()
console = Console()


class SOCShell(cmd.Cmd):
    """
    Interactive SOC analyst shell.
    Provides commands for log ingestion, analysis, and incident response.
    """
    
    intro = """
╔══════════════════════════════════════════════════════════════════╗
║    Offline AI-Assisted Cyber Incident Response System           ║
║                Banking-Grade Security Tool                        ║
╠══════════════════════════════════════════════════════════════════╣
║  Type 'help' for available commands                              ║
║  Type 'exit' to quit                                              ║
╚══════════════════════════════════════════════════════════════════╝
    """
    
    prompt = '\n[CYBER-IR] > '
    
    def __init__(self):
        super().__init__()
        self.loader = get_loader()
        self.pipeline = get_incident_pipeline()
        self.storage = get_elastic_client()
        
        # Verify offline mode
        offline_check = settings.validate_offline_mode()
        if not offline_check['is_offline']:
            console.print("[bold red]WARNING:[/bold red] System not in full offline mode!")
            for issue in offline_check['issues']:
                console.print(f"  - {issue}", style="yellow")
    
    def do_ingest(self, arg):
        """
        Ingest logs from file.
        Usage: ingest <filepath>
        Example: ingest sample_data/banking_logs.json
        """
        if not arg:
            console.print("[red]Error:[/red] Please provide a file path")
            console.print("Usage: ingest <filepath>")
            return
        
        console.print(f"[cyan]Ingesting logs from:[/cyan] {arg}")
        
        result = self.loader.ingest_file(arg)
        
        if result['success']:
            table = Table(title="Ingestion Summary")
            table.add_column("Metric", style="cyan")
            table.add_column("Count", style="green")
            
            table.add_row("Parsed Logs", str(result.get('parsed_count', 0)))
            table.add_row("Normalized Logs", str(result.get('normalized_count', 0)))
            table.add_row("Indexed Logs", str(result.get('indexed_count', 0)))
            
            console.print(table)
        else:
            console.print(f"[red]Ingestion failed:[/red] {result.get('error')}")
    
    def do_analyze(self, arg):
        """
        Run full incident detection pipeline.
        Usage: analyze [hours]
        Default: 24 hours
        Example: analyze 48
        """
        hours = 24
        if arg:
            try:
                hours = int(arg)
            except ValueError:
                console.print("[red]Error:[/red] Hours must be a number")
                return
        
        console.print(f"[cyan]Running analysis on last {hours} hours...[/cyan]")
        
        with console.status("[bold green]Processing...") as status:
            result = self.pipeline.run_full_pipeline(time_window_hours=hours)
        
        if result['success']:
            panel = Panel(
                f"""
[cyan]Logs Analyzed:[/cyan] {result['logs_analyzed']}
[yellow]Anomalies Detected:[/yellow] {result['anomalies_detected']}
[red]Incidents Created:[/red] {result['incidents_created']}
[magenta]High Severity:[/magenta] {result.get('high_severity_count', 0)}
[green]Duration:[/green] {result['duration_seconds']:.1f}s
                """.strip(),
                title="[bold]Analysis Complete[/bold]",
                border_style="green"
            )
            console.print(panel)
        else:
            console.print("[red]Analysis failed[/red]")
    
    def do_incidents(self, arg):
        """
        List incidents sorted by priority.
        Usage: incidents [severity]
        Severity: CRITICAL, HIGH, MEDIUM, LOW, INFO
        Example: incidents HIGH
        """
        severity = arg.upper() if arg else None
        
        incidents = self.pipeline.list_incidents(severity=severity, limit=20)
        
        if not incidents:
            console.print("[yellow]No incidents found[/yellow]")
            return
        
        table = Table(title=f"Incidents{' - ' + severity if severity else ''}")
        table.add_column("ID", style="cyan", no_wrap=True)
        table.add_column("Severity", style="bold")
        table.add_column("Fidelity", style="magenta")
        table.add_column("Events", style="green")
        table.add_column("Summary", style="white")
        
        for incident in incidents[:15]:
            severity_color = {
                'CRITICAL': 'bold red',
                'HIGH': 'red',
                'MEDIUM': 'yellow',
                'LOW': 'blue',
                'INFO': 'white'
            }.get(incident.get('severity', 'INFO'), 'white')
            
            incident_id_short = incident['incident_id'][-12:]
            fidelity = incident.get('fidelity_score', 0)
            
            table.add_row(
                incident_id_short,
                f"[{severity_color}]{incident.get('severity', 'INFO')}[/{severity_color}]",
                f"{fidelity:.2f}",
                str(incident.get('event_count', 0)),
                incident.get('summary', '')[:50]
            )
        
        console.print(table)
    
    def do_playbook(self, arg):
        """
        Display incident response playbook.
        Usage: playbook <incident_id>
        Example: playbook INC-20260216-a3f2b1c8
        """
        if not arg:
            console.print("[red]Error:[/red] Please provide an incident ID")
            return
        
        # Find incident (supports partial ID)
        incidents = self.pipeline.list_incidents(limit=100)
        incident = None
        for inc in incidents:
            if arg.lower() in inc['incident_id'].lower():
                incident = inc
                break
        
        if not incident:
            console.print(f"[red]Incident not found:[/red] {arg}")
            return
        
        playbook = incident.get('playbook', {})
        
        if not playbook:
            console.print("[yellow]No playbook available for this incident[/yellow]")
            return
        
        # Display playbook
        console.print(Panel(
            f"[bold]{incident['incident_id']}[/bold]\n"
            f"Classification: {playbook.get('classification', 'Unknown')}\n"
            f"Severity: {playbook.get('severity', 'Unknown')}",
            title="Incident Response Playbook",
            border_style="cyan"
        ))
        
        for phase_name, phase_data in playbook.get('phases', {}).items():
            console.print(f"\n[bold cyan]═══ {phase_data.get('phase', phase_name)} ═══[/bold cyan]")
            console.print(f"[italic]{phase_data.get('objective', '')}[/italic]\n")
            
            for step in phase_data.get('steps', []):
                console.print(f"[yellow]{step['step']}.[/yellow] [bold]{step['action']}[/bold]")
                console.print(f"   {step['description']}")
                if step.get('details'):
                    console.print(f"   [dim]{step['details']}[/dim]")
                console.print()
    
    def do_explain(self, arg):
        """
        Show detailed explanation for incident ranking.
        Usage: explain <incident_id>
        """
        if not arg:
            console.print("[red]Error:[/red] Please provide an incident ID")
            return
        
        incidents = self.pipeline.list_incidents(limit=100)
        incident = None
        for inc in incidents:
            if arg.lower() in inc['incident_id'].lower():
                incident = inc
                break
        
        if not incident:
            console.print(f"[red]Incident not found:[/red] {arg}")
            return
        
        # Display detailed analysis
        console.print(Panel(
            f"[bold cyan]Incident:[/bold cyan] {incident['incident_id']}\n"
            f"[bold yellow]Fidelity Score:[/bold yellow] {incident.get('fidelity_score', 0):.3f}",
            title="Incident Explanation",
            border_style="magenta"
        ))
        
        # Score breakdown
        console.print("\n[bold]Score Breakdown:[/bold]")
        breakdown = incident.get('score_breakdown', {})
        weights = incident.get('weights', {})
        
        table = Table()
        table.add_column("Factor", style="cyan")
        table.add_column("Score", style="yellow")
        table.add_column("Weight", style="blue")
        table.add_column("Contribution", style="green")
        
        for key, score in breakdown.items():
            factor_name = key.replace('_score', '').replace('_', ' ').title()
            weight_key = key.replace('_score', '')
            weight = weights.get(weight_key, 0)
            contribution = score * weight
            
            table.add_row(
                factor_name,
                f"{score:.3f}",
                f"{weight:.2f}",
                f"{contribution:.3f}"
            )
        
        console.print(table)
        
        # Explanation
        explanation = incident.get('explanation', [])
        if explanation:
            console.print("\n[bold]Key Factors:[/bold]")
            for exp in explanation:
                console.print(f"  • {exp}")
        
        # Analysis summary
        analysis = incident.get('analysis', {})
        if analysis:
            console.print(f"\n[bold]Classification:[/bold] {analysis.get('classification', 'Unknown')}")
            console.print(f"[bold]Summary:[/bold] {analysis.get('summary', '')}")
    
    def do_stats(self, arg):
        """
        Display system statistics.
        Usage: stats
        """
        console.print("[cyan]Gathering system statistics...[/cyan]")
        
        # Storage stats
        log_count = self.storage.count('logs')
        incident_count = self.storage.count('incidents')
        
        # Incident severity breakdown
        incidents = self.pipeline.list_incidents(limit=1000)
        severity_counts = {}
        for inc in incidents:
            sev = inc.get('severity', 'INFO')
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
        
        # Display
        table =Table(title="System Statistics")
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="green")
        
        table.add_row("Total Logs Indexed", f"{log_count:,}")
        table.add_row("Total Incidents", f"{incident_count:,}")
        table.add_row("Critical Incidents", str(severity_counts.get('CRITICAL', 0)))
        table.add_row("High Severity", str(severity_counts.get('HIGH', 0)))
        table.add_row("Medium Severity", str(severity_counts.get('MEDIUM', 0)))
        table.add_row("Storage Backend", "Elasticsearch" if not self.storage.fallback_mode else "In-Memory")
        table.add_row("LLM Available", "Yes" if self.pipeline.agent.llm.is_available() else "No (Rule-based)")
        
        console.print(table)
    
    def do_exit(self, arg):
        """Exit the application."""
        console.print("[cyan]Shutting down...[/cyan]")
        return True
    
    def do_quit(self, arg):
        """Exit the application."""
        return self.do_exit(arg)
    
    def default(self, line):
        """Handle unknown commands."""
        console.print(f"[red]Unknown command:[/red] {line}")
        console.print("Type 'help' for available commands")
    
    def emptyline(self):
        """Do nothing on empty line."""
        pass


def run_shell():
    """Run the interactive SOC shell."""
    # Setup logging
    setup_logger()
    
    # Start shell
    shell = SOCShell()
    shell.cmdloop()
