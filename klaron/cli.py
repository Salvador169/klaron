"""Klaron command-line interface."""

from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from klaron import __version__
from klaron.aws.context import ScanContext
from klaron.checks.base import Status, all_checks
from klaron.engine import scan as run_scan
from klaron.frameworks.loader import FRAMEWORKS, PAID_FRAMEWORKS, load_framework, validate_mappings
from klaron import licensing
from klaron.report import json_report, markdown

app = typer.Typer(
    help="Scan your AWS infrastructure for NIS2 and ISO 27001 compliance gaps.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()
err = Console(stderr=True)


class Format(str, Enum):
    markdown = "markdown"
    json = "json"


def _version_cb(value: bool):
    if value:
        console.print(f"klaron {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False, "--version", callback=_version_cb, is_eager=True, help="Show version and exit."
    ),
):
    """Klaron — open-source AWS compliance scanner for NIS2 & ISO 27001."""


@app.command()
def scan(
    framework: list[str] = typer.Option(
        ["nis2"], "--framework", "-f", help="Frameworks to assess (repeatable). E.g. nis2, iso27001."
    ),
    region: Optional[list[str]] = typer.Option(
        None, "--region", "-r", help="AWS region(s) to scan (repeatable). Defaults to your profile region."
    ),
    profile: Optional[str] = typer.Option(None, "--profile", "-p", help="AWS named profile to use."),
    output_format: Format = typer.Option(Format.markdown, "--format", help="Report format."),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Write report to a file instead of stdout."),
    fail_on_gap: bool = typer.Option(
        False, "--fail-on-gap", help="Exit with code 1 if any compliance gaps are found (for CI)."
    ),
) -> None:
    """Run a compliance scan against your AWS account."""
    # Resolve & license-gate the requested frameworks.
    slugs: list[str] = []
    for f in framework:
        slug = f.lower()
        if slug not in FRAMEWORKS:
            err.print(f"[red]Unknown framework '{f}'. Known: {', '.join(FRAMEWORKS)}[/red]")
            raise typer.Exit(code=2)
        if slug in PAID_FRAMEWORKS and not licensing.is_enabled("iso27001_report"):
            err.print(
                f"[yellow]Skipping '{slug}': it's a Klaron Pro feature. "
                f"Set KLARON_LICENSE_KEY or see https://klaron.dev/pro[/yellow]"
            )
            continue
        slugs.append(slug)
    if not slugs:
        err.print("[red]No frameworks to scan.[/red]")
        raise typer.Exit(code=2)

    err.print(f"[dim]Connecting to AWS (profile={profile or 'default'})…[/dim]")
    try:
        ctx = ScanContext.build(profile=profile, regions=region)
    except Exception as e:  # noqa: BLE001
        err.print(f"[red]Could not initialise AWS session: {e}[/red]")
        raise typer.Exit(code=2)

    err.print(f"[dim]Scanning account {ctx.account_id} in {', '.join(ctx.regions)}…[/dim]")
    result = run_scan(ctx, slugs)

    rendered = json_report.render(result) if output_format == Format.json else markdown.render(result)
    if output:
        output.write_text(rendered)
        err.print(f"[green]Report written to {output}[/green]")
    else:
        console.print(rendered) if output_format == Format.json else console.print(rendered, markup=False)

    total_gaps = sum(len(result.gaps(s)) for s in slugs)
    err.print(f"[bold]{total_gaps} gap(s) found across {len(slugs)} framework(s).[/bold]")
    if fail_on_gap and total_gaps:
        raise typer.Exit(code=1)


@app.command()
def demo(
    output_format: Format = typer.Option(Format.markdown, "--format", help="Report format."),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Write report to a file instead of stdout."),
) -> None:
    """Scan a fake, in-memory AWS account — see a real report with no credentials."""
    from klaron.demo import MotoNotInstalled, run_demo

    err.print("[dim]Spinning up a mocked AWS account with sample resources…[/dim]")
    try:
        result = run_demo()
    except MotoNotInstalled as e:
        err.print(f"[red]{e}[/red]")
        raise typer.Exit(code=2)

    rendered = json_report.render(result) if output_format == Format.json else markdown.render(result)
    if output:
        output.write_text(rendered)
        err.print(f"[green]Report written to {output}[/green]")
    else:
        console.print(rendered) if output_format == Format.json else console.print(rendered, markup=False)
    err.print("[dim]This was a demo. Run 'klaron scan' against a real account when you have AWS credentials.[/dim]")


@app.command()
def checks() -> None:
    """List all available compliance checks."""
    table = Table(title="Klaron checks")
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("Severity")
    table.add_column("Service")
    table.add_column("Title")
    for c in sorted(all_checks(), key=lambda c: c.id):
        table.add_row(c.id, c.severity, c.service, c.title)
    console.print(table)


@app.command()
def frameworks() -> None:
    """List supported compliance frameworks and their control coverage."""
    known = {c.id for c in all_checks()}
    table = Table(title="Klaron frameworks")
    table.add_column("Slug", style="cyan")
    table.add_column("Name")
    table.add_column("Controls")
    table.add_column("Assessed")
    table.add_column("Tier")
    for slug in FRAMEWORKS:
        fw = load_framework(slug)
        assessed = sum(1 for c in fw.controls if c.checks)
        tier = "Pro" if slug in PAID_FRAMEWORKS else "Free"
        table.add_row(slug, fw.name, str(len(fw.controls)), f"{assessed}/{len(fw.controls)}", tier)
    console.print(table)

    problems = validate_mappings(known)
    if problems:
        err.print("[red]Mapping problems:[/red]")
        for p in problems:
            err.print(f"  - {p}")


if __name__ == "__main__":
    app()
