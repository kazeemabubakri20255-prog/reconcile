"""Command-line entry point for the Python enrichment layer.

The commands that enrich findings and render the report are added in later
phases; this phase ships the skeleton and a version command so the package is
runnable end to end.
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
    """Reconcile enrichment layer.

    Subcommands (enrich, render) are added in later phases.
    """


@app.command()
def version() -> None:
    """Print the enrichment layer version."""
    typer.echo(f"reconcile-enrich {__version__}")


if __name__ == "__main__":
    app()
