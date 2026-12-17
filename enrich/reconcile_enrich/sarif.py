"""Render an enriched report as SARIF 2.1.0, for GitHub code scanning and other SARIF viewers.

SARIF was designed for source code, and Reconcile's findings live on hosts and URLs instead. So:

- each finding's target (URL, or host:port) is its location, and the host is also given as a
  logical location;
- GitHub code scanning only shows alerts whose location is a file in the repository, so
  ``anchor`` can point every result at a file that is (for example the scan file you committed),
  with the real target kept in the message and properties.
"""

from __future__ import annotations

import json
import re

from . import __version__
from .attack import technique_names
from .models import Finding, Report, Severity

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/kazeemabubakri20255-prog/reconcile"

# SARIF has three result levels; GitHub additionally reads a 0.0-10.0 "security-severity" from the
# rule to rank alerts as critical/high/medium/low. Without a CVSS score we use the middle of each band.
_LEVEL = {
    Severity.critical: "error",
    Severity.high: "error",
    Severity.medium: "warning",
    Severity.low: "note",
    Severity.info: "note",
}
_SECURITY_SEVERITY = {
    Severity.critical: 9.5,
    Severity.high: 8.0,
    Severity.medium: 5.5,
    Severity.low: 2.5,
    Severity.info: 0.0,
}


def _rule_id(f: Finding) -> str:
    """Findings of the same kind share a rule: the first CVE if any, otherwise the title."""
    if f.cve_ids:
        return f.cve_ids[0]
    return "RECONCILE-" + re.sub(r"[^a-z0-9]+", "-", f.title.lower()).strip("-")[:60]


def _location_text(f: Finding) -> str:
    if f.target.url:
        return f.target.url
    return f"{f.target.host}:{f.target.port}" if f.target.port else f.target.host


def _help_markdown(f: Finding) -> str:
    parts = []
    if f.description:
        parts.append(f.description)
    if f.remediation:
        parts.append(f"**Remediation**\n\n{f.remediation}")
    if f.detection:
        parts.append(f"**Detection**\n\n{f.detection}")
    return "\n\n".join(parts) or f.title


def _tags(f: Finding) -> list[str]:
    tags = ["security"]
    # GitHub turns "external/cwe/cwe-79" tags into CWE links on the alert.
    tags += [f"external/cwe/{c.lower()}" for c in f.cwe_ids]
    tags += [f"attack/{t}" for t in f.attack_techniques]
    tags += f.tags
    return tags


def _rule(f: Finding) -> dict:
    severity = (
        f.cvss_score if f.cvss_score is not None else _SECURITY_SEVERITY[f.severity]
    )
    rule = {
        "id": _rule_id(f),
        "name": f.title,
        "shortDescription": {"text": f.title},
        "fullDescription": {"text": f.description or f.title},
        "help": {"text": _help_markdown(f), "markdown": _help_markdown(f)},
        "defaultConfiguration": {"level": _LEVEL[f.severity]},
        "properties": {"tags": _tags(f), "security-severity": f"{severity:.1f}"},
    }
    if f.cve_ids:
        rule["helpUri"] = f"https://nvd.nist.gov/vuln/detail/{f.cve_ids[0]}"
    return rule


def _result(f: Finding, anchor: str | None) -> dict:
    where = _location_text(f)
    names = technique_names()
    sources = sorted({e.source_tool.value for e in f.evidence})
    message = f"{f.title} on {where}"
    if sources:
        message += f" (reported by {', '.join(sources)})"

    location: dict = {"logicalLocations": [{"name": f.target.host, "kind": "host"}]}
    if anchor:
        location["physicalLocation"] = {
            "artifactLocation": {"uri": anchor},
            "region": {"startLine": 1},
        }
    else:
        location["physicalLocation"] = {"artifactLocation": {"uri": where}}

    return {
        "ruleId": _rule_id(f),
        "level": _LEVEL[f.severity],
        "message": {"text": message},
        "locations": [location],
        # The engine's finding ID is stable across runs, so alerts track the same issue over time.
        "partialFingerprints": {"reconcileFindingId/v1": f.id},
        "properties": {
            "severity": f.severity.value,
            "target": where,
            "cve": f.cve_ids,
            "cwe": f.cwe_ids,
            "attack": [
                {"id": t, "name": names.get(t, "")} for t in f.attack_techniques
            ],
            "cvss": {"score": f.cvss_score, "vector": f.cvss_vector}
            if f.cvss_score is not None
            else None,
            "evidence": [
                {
                    "tool": e.source_tool.value,
                    "reference": e.reference,
                    "detail": e.detail,
                }
                for e in f.evidence
            ],
        },
    }


def render_sarif(report: Report, anchor: str | None = None) -> str:
    rules: dict[str, dict] = {}
    results = []
    for f in sorted(
        report.findings, key=lambda f: (-f.severity.rank, f.target.host, f.title)
    ):
        rule = _rule(f)
        existing = rules.get(rule["id"])
        # When several findings share a rule, the rule carries the highest severity among them.
        if existing is None or float(rule["properties"]["security-severity"]) > float(
            existing["properties"]["security-severity"]
        ):
            rules[rule["id"]] = rule
        results.append(_result(f, anchor))
    log = {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Reconcile",
                        "semanticVersion": __version__,
                        "informationUri": INFO_URI,
                        "rules": sorted(rules.values(), key=lambda r: r["id"]),
                    }
                },
                "properties": {
                    "generatedBy": report.generated_by,
                    "schemaVersion": report.schema_version,
                },
                "results": results,
            }
        ],
    }
    return json.dumps(log, indent=2)
