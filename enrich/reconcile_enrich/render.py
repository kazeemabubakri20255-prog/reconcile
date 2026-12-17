"""Render an enriched report to a polished HTML document or Markdown.

HTML is autoescaped, so untrusted text that came from scan output (evidence
details, hostnames) can never inject markup into the report.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import jinja2

from .attack import technique_names
from .models import Report, Severity

_SEVERITY_ORDER = [
    Severity.critical,
    Severity.high,
    Severity.medium,
    Severity.low,
    Severity.info,
]

_COLORS = {
    "critical": "#991b1b",
    "high": "#c2410c",
    "medium": "#b45309",
    "low": "#1d4ed8",
    "info": "#4b5563",
}


def _env() -> jinja2.Environment:
    return jinja2.Environment(
        loader=jinja2.PackageLoader("reconcile_enrich", "templates"),
        autoescape=jinja2.select_autoescape(["html", "xml"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )


def _sorted_findings(report: Report):
    return sorted(
        report.findings,
        key=lambda f: (-f.severity.rank, f.target.host, f.title),
    )


def _summary(report: Report) -> dict:
    counts = {s.value: 0 for s in _SEVERITY_ORDER}
    hosts: set[str] = set()
    for f in report.findings:
        counts[f.severity.value] += 1
        hosts.add(f.target.host)
    return {"counts": counts, "total": len(report.findings), "hosts": len(hosts)}


def _context(report: Report) -> dict:
    return dict(
        report=report,
        findings=_sorted_findings(report),
        summary=_summary(report),
        severity_order=[s.value for s in _SEVERITY_ORDER],
        colors=_COLORS,
        technique_names=technique_names(),
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    )


def render_html(report: Report) -> str:
    return _env().get_template("report.html").render(**_context(report))


def render_markdown(report: Report) -> str:
    return _env().get_template("report.md").render(**_context(report))


FORMATS = ("html", "md", "sarif")


def render(report: Report, fmt: str, anchor: str | None = None) -> str:
    if fmt == "sarif":
        from .sarif import render_sarif

        return render_sarif(report, anchor=anchor)
    return render_markdown(report) if fmt == "md" else render_html(report)


def infer_format(path: str | Path) -> str:
    name = Path(path).name.lower()
    if name.endswith((".sarif", ".sarif.json")):
        return "sarif"
    if name.endswith((".md", ".markdown")):
        return "md"
    return "html"


def write(
    report: Report, path: str | Path, fmt: str | None = None, anchor: str | None = None
) -> str:
    """Render to path; infer format from the extension when fmt is None.
    Returns the format used."""
    fmt = fmt or infer_format(path)
    if fmt not in FORMATS:
        raise ValueError(f"unknown format {fmt!r}; use one of {', '.join(FORMATS)}")
    Path(path).write_text(render(report, fmt, anchor), encoding="utf-8")
    return fmt
