"""Load the engine's findings JSON and write enriched output.

load_report validates the engine's JSON against the Pydantic model, so any drift
between the Go and Python sides of the shared contract fails loudly here instead
of producing a silently wrong report.
"""

from __future__ import annotations

from pathlib import Path

from .models import Report


def load_report(path: str | Path) -> Report:
    data = Path(path).read_text(encoding="utf-8")
    return Report.model_validate_json(data)


def save_report(report: Report, path: str | Path) -> None:
    out = report.model_dump_json(indent=2, exclude_none=True)
    Path(path).write_text(out + "\n", encoding="utf-8")
