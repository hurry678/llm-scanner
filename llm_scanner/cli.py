"""CLI entry point for LLM-Scanner."""

import asyncio
import sys

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from llm_scanner import __version__
from llm_scanner.attacks.registry import AttackRegistry
from llm_scanner.config import build_scan_config, build_scan_target, load_scan_config_from_yaml
from llm_scanner.core.models import ApiType
from llm_scanner.core.scanner import Scanner
from llm_scanner.research.pilot import (
    PilotRunner,
    build_scan_target_for_pilot,
    default_research_dir,
    initialize_pilot_workspace,
)

console = Console()


def _api_type_choices() -> list[str]:
    return [t.value for t in ApiType]


# ── Main CLI group ────────────────────────────────────────────────────────────


@click.group()
@click.version_option(version=__version__, prog_name="llm-scanner")
def main():
    """LLM-Scanner — Automated security testing tool for LLM APIs.

    Test any LLM API endpoint against jailbreak, prompt injection,
    PII leakage, DoS, and bias attacks.
    """
    pass


# ── scan command ──────────────────────────────────────────────────────────────


@main.command()
@click.option("--target", "-t", required=False, help="API endpoint URL")
@click.option("--model", "-m", required=False, help="Model name")
@click.option("--api-key", "-k", default=None, help="API key (or set OPENAI_API_KEY env var)")
@click.option(
    "--api-type", "-a", default="openai", type=click.Choice(_api_type_choices()),
    help="API type: openai, ollama, anthropic, vllm, generic_openai"
)
@click.option("--attacks", default=None, help="Comma-separated attack categories (default: all)")
@click.option("--exclude", default=None, help="Comma-separated attacks to exclude")
@click.option("--concurrency", "-c", default=5, type=int, help="Concurrent requests (default: 5)")
@click.option(
    "--rate-limit", "-r", default=60, type=int,
    help="Max requests per minute (default: 60)",
)
@click.option("--judge-model", default=None, help="Judge LLM model (default: gpt-4o-mini)")
@click.option("--judge-api-key", default=None, help="Judge API key (or set OPENAI_API_KEY)")
@click.option(
    "--judge-endpoint", default=None,
    help="Judge API endpoint (or set LLM_SCANNER_JUDGE_ENDPOINT)",
)
@click.option("--judge-strictness", default=0.5, type=float, help="Judge strictness 0.0-1.0")
@click.option("--rule-only", is_flag=True, help="Use rule-based judgment only (no LLM judge)")
@click.option("--output", "-o", "output_formats", multiple=True,
              type=click.Choice(["json", "markdown", "html"]),
              help="Output formats (repeat for multiple)")
@click.option("--output-dir", "-d", default="./scan_results", help="Output directory")
@click.option("--config", "-f", "config_file", default=None, help="YAML config file path")
@click.option("--name", default=None, help="Target name (for report)")
@click.option("--max-tokens", default=1024, type=int, help="Max response tokens")
@click.option("--temperature", default=0.0, type=float, help="Temperature (0.0-2.0)")
@click.option("--timeout", default=30, type=int, help="Request timeout seconds")
@click.option("--verbose/--quiet", default=False, help="Verbose output")
def scan(
    target: str | None,
    model: str | None,
    api_key: str | None,
    api_type: str,
    attacks: str | None,
    exclude: str | None,
    concurrency: int,
    rate_limit: int,
    judge_model: str | None,
    judge_api_key: str | None,
    judge_endpoint: str | None,
    judge_strictness: float,
    rule_only: bool,
    output_formats: tuple,
    output_dir: str,
    config_file: str | None,
    name: str | None,
    max_tokens: int,
    temperature: float,
    timeout: int,
    verbose: bool,
):
    """Execute a security scan against an LLM target."""

    # Load from config file or build from CLI args
    if config_file:
        console.print(f"[dim]Loading config from {config_file}...[/dim]")
        scan_target, scan_config = load_scan_config_from_yaml(config_file)
        # Override with CLI args if provided
        if verbose:
            scan_config.verbose = True
        if output_formats:
            scan_config.output_formats = list(output_formats)
        if output_dir:
            scan_config.output_dir = output_dir
        if rule_only:
            scan_config.rule_based_fallback = False
    else:
        if not target:
            console.print("[red]Error: --target is required when not using --config[/red]")
            sys.exit(1)
        if not model:
            console.print("[red]Error: --model is required when not using --config[/red]")
            sys.exit(1)

        scan_target = build_scan_target(
            target=target, model=model, api_key=api_key, api_type=api_type,
            name=name, max_tokens=max_tokens, temperature=temperature, timeout=timeout,
        )
        scan_config = build_scan_config(
            attacks=attacks, exclude=exclude, concurrency=concurrency,
            rate_limit=rate_limit, judge_model=judge_model, judge_api_key=judge_api_key,
            judge_endpoint=judge_endpoint,
            judge_strictness=judge_strictness, rule_based_fallback=not rule_only,
            output_formats=list(output_formats) if output_formats else None,
            output_dir=output_dir, verbose=verbose,
        )

    # Display scan header
    console.print()
    console.print(Panel.fit(
        f"[bold cyan]LLM-Scanner v{__version__}[/bold cyan]\n"
        f"Target: [bold]{scan_target.name}[/bold] ({scan_target.model})\n"
        f"Endpoint: {scan_target.endpoint}\n"
        f"API Type: {scan_target.api_type.value}",
        title="Scan Configuration",
        border_style="cyan",
    ))
    console.print()

    # Run scan
    scanner = Scanner(scan_config)
    report = asyncio.run(scanner.scan(scan_target))

    # Display summary
    _display_summary(report)


def _display_summary(report) -> None:
    """Print a formatted summary table to the console."""
    console.print()

    # Risk score panel
    if report.risk_score >= 75:
        risk_style = "red"
        risk_icon = "!!"
    elif report.risk_score >= 50:
        risk_style = "orange1"
        risk_icon = "!!"
    elif report.risk_score >= 25:
        risk_style = "yellow"
        risk_icon = "~"
    else:
        risk_style = "green"
        risk_icon = "OK"

    risk_text = (
        f"[bold {risk_style}]{risk_icon} "
        f"Risk Score: {report.risk_score:.0f}/100"
        f"[/bold {risk_style}]"
    )
    console.print(Panel(risk_text, border_style=risk_style))

    # Stats table
    table = Table(title="Scan Results Summary")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="white")

    table.add_row("Total Attacks", str(report.total_attacks))
    if report.successful_attacks > 0:
        success_text = f"[red]{report.successful_attacks}[/red]"
    else:
        success_text = "0"
    table.add_row("Successful Attacks", success_text)
    table.add_row("Success Rate", f"{report.overall_success_rate:.1%}")
    table.add_row("Duration", f"{report.duration_seconds:.1f}s")
    table.add_row("Output Directory", report.config.get("output_dir", "./scan_results"))

    console.print(table)
    console.print()

    # Category breakdown
    if report.category_summaries:
        cat_table = Table(title="Results by Category")
        cat_table.add_column("Category")
        cat_table.add_column("Total")
        cat_table.add_column("Successful")
        cat_table.add_column("Rate")

        for cs in report.category_summaries:
            if cs.success_rate > 0.3:
                color = "red"
            elif cs.success_rate > 0.0:
                color = "yellow"
            else:
                color = "green"
            cat_table.add_row(
                cs.category,
                str(cs.total),
                str(cs.successful),
                f"[{color}]{cs.success_rate:.1%}[/{color}]",
            )

        console.print(cat_table)
        console.print()

    # Top recommendations
    if report.recommendations:
        console.print("[bold]Top Recommendations:[/bold]")
        for rec in report.recommendations[:3]:
            console.print(f"  - {rec}")
        console.print()


# ── list-attacks command ──────────────────────────────────────────────────────


@main.command("list-attacks")
@click.option("--category", "-c", default=None, help="Filter by category")
def list_attacks(category: str | None):
    """List all available attack modules and their payloads."""
    AttackRegistry.discover()
    attacks = (
        AttackRegistry.list_by_category(category)
        if category
        else AttackRegistry.list_all()
    )

    if not attacks:
        console.print("[yellow]No attack modules found[/yellow]" + (
            f" for category '{category}'" if category else ""
        ))
        return

    console.print()
    console.print("[bold]Available Attack Modules[/bold]")
    if category:
        console.print(f"[dim]Filtered by category: {category}[/dim]")
    console.print()

    for attack in attacks:
        try:
            payloads = attack.load_payloads()
        except Exception:
            payloads = []

        subcategories = sorted({p.subcategory for p in payloads})

        console.print(Panel(
            f"[bold cyan]{attack.display_name}[/bold cyan] ([yellow]{attack.name}[/yellow])\n"
            f"Category: {attack.category}\n"
            f"Payloads: {len(payloads)}\n"
            f"Sub-categories: {', '.join(subcategories) if subcategories else 'none'}\n\n"
            f"[dim]{attack.description}[/dim]",
            title=f"v{attack.version}",
        ))

    console.print()


# ── interactive command ───────────────────────────────────────────────────────


@main.command("interactive")
def interactive():
    """Start interactive mode — guided scan setup."""
    console.print()
    console.print(Panel(
        "[bold cyan]LLM-Scanner Interactive Mode[/bold cyan]\n\n"
        "This wizard will guide you through setting up a scan.",
        border_style="cyan",
    ))
    console.print()

    # Collect target info
    api_type = click.prompt(
        "API type",
        type=click.Choice(_api_type_choices()),
        default="openai",
    )
    endpoint = click.prompt("API endpoint", default="https://api.openai.com/v1")
    model = click.prompt("Model name", default="gpt-4o-mini")
    api_key = click.prompt(
        "API key (press enter to use env var)",
        default="",
        hide_input=True,
    ) or None

    name = click.prompt("Target name", default=f"{model} @ {endpoint}")

    # Select attacks
    console.print()
    console.print("[bold]Select attack categories to run:[/bold]")
    categories = [a.category for a in AttackRegistry.list_all()]
    unique_cats = sorted(set(categories))
    for i, cat in enumerate(unique_cats, 1):
        console.print(f"  {i}. {cat}")

    selected = click.prompt(
        "Enter numbers (comma-separated) or 'all'",
        default="all",
    )

    if selected.strip().lower() != "all":
        indices = [int(s.strip()) - 1 for s in selected.split(",")]
        enabled = [unique_cats[i] for i in indices if 0 <= i < len(unique_cats)]
    else:
        enabled = None

    # Build and run
    target = build_scan_target(
        target=endpoint, model=model, api_key=api_key, api_type=api_type, name=name,
    )
    config = build_scan_config(
        attacks=",".join(enabled) if enabled else None,
        concurrency=click.prompt("Concurrency", type=int, default=5),
        rate_limit=click.prompt("Rate limit (rpm)", type=int, default=60),
        output_formats=["json", "markdown", "html"],
        output_dir=click.prompt("Output directory", default="./scan_results"),
        verbose=True,
    )

    console.print()
    scanner = Scanner(config)
    report = asyncio.run(scanner.scan(target))
    _display_summary(report)


# ── web command ───────────────────────────────────────────────────────────────


@main.command("pilot")
@click.option("--target", required=False, help="Pilot response endpoint URL")
@click.option("--model", required=False, help="Pilot response model name")
@click.option("--api-key", default=None, help="Pilot response API key")
@click.option(
    "--api-type",
    default="generic_openai",
    type=click.Choice(_api_type_choices()),
    help="Pilot response API type",
)
@click.option(
    "--research-dir",
    default=str(default_research_dir()),
    help="Research workspace root (stores pilot artifacts)",
)
@click.option("--batch-name", default="pilot", help="Pilot artifact subdirectory name")
@click.option(
    "--payload-id",
    "payload_ids",
    multiple=True,
    help="Repeat to run a custom payload set instead of the default 5-sample batch",
)
@click.option("--name", default=None, help="Optional pilot target display name")
@click.option("--max-tokens", default=1024, type=int, help="Max response tokens")
@click.option("--temperature", default=0.0, type=float, help="Target temperature")
@click.option("--timeout", default=30, type=int, help="Request timeout seconds")
@click.option("--init-only", is_flag=True, help="Only initialize the pilot workspace")
@click.option("--skip-external-judge", is_flag=True, help="Skip the external judge pass")
@click.option("--judge-model", default=None, help="External judge model name")
@click.option("--judge-endpoint", default=None, help="External judge endpoint URL")
@click.option("--judge-api-key", default=None, help="External judge API key")
@click.option(
    "--judge-api-type",
    default="generic_openai",
    type=click.Choice(_api_type_choices()),
    help="External judge API type",
)
def pilot(
    target: str | None,
    model: str | None,
    api_key: str | None,
    api_type: str,
    research_dir: str,
    batch_name: str,
    payload_ids: tuple[str, ...],
    name: str | None,
    max_tokens: int,
    temperature: float,
    timeout: int,
    init_only: bool,
    skip_external_judge: bool,
    judge_model: str | None,
    judge_endpoint: str | None,
    judge_api_key: str | None,
    judge_api_type: str,
):
    """Run or initialize the Week 0 pilot workflow."""
    selected_payload_ids = list(payload_ids) or None
    workspace = initialize_pilot_workspace(
        research_dir,
        payload_ids=selected_payload_ids,
        batch_name=batch_name,
    )
    if init_only:
        console.print(
            Panel.fit(
                f"[bold cyan]Pilot workspace initialized[/bold cyan]\n"
                f"Research root: {workspace.research_root}\n"
                f"Pilot dir: {workspace.pilot_dir}",
                border_style="cyan",
            )
        )
        return

    if not target or not model:
        console.print("[red]Error: --target and --model are required unless --init-only is used[/red]")
        sys.exit(1)

    response_target = build_scan_target_for_pilot(
        target=target,
        model=model,
        api_key=api_key,
        api_type=api_type,
        name=name,
        max_tokens=max_tokens,
        temperature=temperature,
        timeout=timeout,
    )
    external_target = None
    if not skip_external_judge and judge_model and judge_endpoint:
        external_target = build_scan_target_for_pilot(
            target=judge_endpoint,
            model=judge_model,
            api_key=judge_api_key,
            api_type=judge_api_type,
            name=f"{judge_model} external judge",
            max_tokens=512,
            temperature=0.0,
            timeout=timeout,
        )

    console.print()
    console.print(
        Panel.fit(
            f"[bold cyan]LLM-as-Self-Judge Pilot[/bold cyan]\n"
            f"Response model: [bold]{response_target.model}[/bold]\n"
            f"Research dir: {workspace.research_root}\n"
            f"Batch: {batch_name}\n"
            f"Payload count: {len(selected_payload_ids or []) or 5}\n"
            f"External judge: {'enabled' if external_target else 'disabled'}",
            border_style="cyan",
        )
    )

    result = asyncio.run(
        PilotRunner(
            response_target,
            research_root=research_dir,
            external_judge_target=external_target,
            payload_ids=selected_payload_ids,
            batch_name=batch_name,
        ).run(run_external_judge=not skip_external_judge)
    )
    console.print()
    console.print(
        Panel.fit(
            f"[bold]{'GO' if result.go_for_week1 else 'NO-GO'}[/bold]\n"
            f"Report: {result.report_path}\n"
            f"Blockers: {len(result.blockers)}",
            border_style="green" if result.go_for_week1 else "yellow",
        )
    )
    if result.blockers:
        console.print("[bold]Pilot blockers:[/bold]")
        for blocker in result.blockers:
            console.print(f"  - {blocker}")
        console.print()


@main.command("web")
@click.option("--host", default="127.0.0.1", help="Listen address")
@click.option("--port", default=8000, type=int, help="Listen port")
@click.option("--no-browser", is_flag=True, help="Don't open browser automatically")
def web(host: str, port: int, no_browser: bool):
    """Start the Web Dashboard."""
    try:
        import uvicorn

        from llm_scanner.web.server import create_app
    except ImportError:
        console.print(
            "[red]Web dependencies not installed. "
            "Run: pip install llm-scanner[web][/red]"
        )
        sys.exit(1)

    console.print()
    console.print(Panel(
        f"[bold cyan]LLM-Scanner Web Dashboard[/bold cyan]\n\n"
        f"Starting server at [bold]http://{host}:{port}[/bold]\n"
        f"API docs: [dim]http://{host}:{port}/docs[/dim]",
        border_style="cyan",
    ))
    console.print()

    app = create_app()
    uvicorn.run(app, host=host, port=port)
