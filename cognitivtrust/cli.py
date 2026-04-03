"""CLI for cognitivtrust — policy generation for AI-generated code workflows."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from cognitivtrust import __version__
from cognitivtrust.main import run_generate

app = typer.Typer(
    name="cognitivtrust",
    help="Turn application needs or security policies into repo-level rules for AI-generated code.",
    no_args_is_help=True,
    rich_markup_mode="rich",
)
console = Console()


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"cognitivtrust {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Optional[bool] = typer.Option(
        None,
        "--version",
        "-v",
        help="Show version and exit.",
        callback=_version_callback,
        is_eager=True,
    ),
) -> None:
    """CognitivTrust — repo-level security policy generator."""


@app.command()
def generate_policy(
    description: Optional[str] = typer.Option(
        None,
        "--description",
        "-d",
        help="Natural-language description of your application and security requirements.",
    ),
    rule_file: Optional[str] = typer.Option(
        None,
        "--rule-file",
        "-f",
        help="Path to an existing rule/policy file (YAML or JSON).",
    ),
    output_dir: str = typer.Option(
        ".",
        "--output-dir",
        "-o",
        help="Directory to write generated files to.",
    ),
    project_name: str = typer.Option(
        "untitled",
        "--project-name",
        "-n",
        help="Project name for the generated policy.",
    ),
) -> None:
    """Generate security policy files from a description or existing rules.

    Produces two files:
    - .ct-policy.yml  (machine-readable policy for scanners)
    - AGENTS.md       (LLM-friendly instructions for AI IDEs)
    """
    if not description and not rule_file:
        console.print(
            "[red]Error:[/red] Provide either --description or --rule-file",
            style="bold",
        )
        raise typer.Exit(1)

    if description and rule_file:
        console.print(
            "[red]Error:[/red] Provide either --description or --rule-file, not both",
            style="bold",
        )
        raise typer.Exit(1)

    if rule_file and not Path(rule_file).exists():
        console.print(f"[red]Error:[/red] File not found: {rule_file}")
        raise typer.Exit(1)

    with console.status("[bold green]Generating security policy..."):
        try:
            result = run_generate(
                description=description,
                rule_file=rule_file,
                output_dir=output_dir,
                project_name=project_name,
            )
        except Exception as exc:
            console.print(f"[red]Error:[/red] {exc}")
            raise typer.Exit(1)

    table = Table(title="Generation Summary", show_header=False, border_style="green")
    table.add_column("Field", style="bold")
    table.add_column("Value")
    table.add_row("Application Type", result.application_type)
    table.add_row("Source Mode", result.source_mode.value)
    table.add_row("Rules Generated", str(result.rules_count))
    table.add_row("LLM Used", "Yes" if result.llm_used else "No (template/heuristic only)")
    table.add_row("Policy File", result.policy_path)
    table.add_row("Instructions File", result.instructions_path)
    console.print(table)

    if result.warnings:
        for warning in result.warnings:
            console.print(f"[yellow]Warning:[/yellow] {warning}")

    console.print(
        Panel(
            f"[green]Done![/green] Generated {result.rules_count} rules for "
            f"[bold]{result.application_type}[/bold] application.\n\n"
            f"Policy:       {result.policy_path}\n"
            f"Instructions: {result.instructions_path}",
            title="CognitivTrust",
            border_style="green",
        )
    )


def app_entry() -> None:
    """Entry point for the CLI (called from pyproject.toml console_scripts)."""
    app()
