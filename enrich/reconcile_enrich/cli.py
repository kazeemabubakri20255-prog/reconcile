"""Command-line entry point for the Python enrichment layer.

Reads the engine's normalized findings JSON, enriches it, and renders the report
as HTML, Markdown or SARIF.
"""

from __future__ import annotations

import typer

from . import __version__

app = typer.Typer(
    help="Reconcile enrichment layer — enrich normalized findings and render the report.",
    no_args_is_help=True,
)


@app.callback()
def main() -> None:
    """Reconcile enrichment layer."""


@app.command()
def version() -> None:
    """Print the enrichment layer version."""
    typer.echo(f"reconcile-enrich {__version__}")


@app.command()
def enrich(
    in_path: str = typer.Option(
        ..., "--in", help="engine findings JSON (from `reconcile ingest`)"
    ),
    out_path: str = typer.Option(
        ..., "--out", "-o", help="path to write enriched findings JSON"
    ),
) -> None:
    """Attach MITRE ATT&CK techniques and reconcile severity against CVSS."""
    from .enrich import enrich_report
    from .io import load_report, save_report

    report = load_report(in_path)
    report = enrich_report(report)
    save_report(report, out_path)
    typer.echo(f"enriched {len(report.findings)} findings -> {out_path}")


@app.command()
def render(
    in_path: str = typer.Option(..., "--in", help="enriched findings JSON"),
    out_path: str = typer.Option(
        ..., "--out", "-o", help="output report (.html, .md or .sarif)"
    ),
    fmt: str = typer.Option(
        None, "--format", help="html, md or sarif (default: inferred from --out)"
    ),
    anchor: str = typer.Option(
        None,
        "--anchor",
        help="SARIF only: repository file to attach every result to, so GitHub code scanning shows them",
    ),
) -> None:
    """Render an enriched report as HTML, Markdown or SARIF 2.1.0."""
    from . import render as renderer
    from .io import load_report

    report = load_report(in_path)
    try:
        used = renderer.write(report, out_path, fmt, anchor)
    except ValueError as e:
        raise typer.BadParameter(str(e)) from None
    typer.echo(f"rendered {len(report.findings)} findings -> {out_path} ({used})")


if __name__ == "__main__":
    app()
