"""Enrich normalized findings: attach ATT&CK techniques, reconcile severity."""

from __future__ import annotations

from .attack import map_techniques
from .models import Finding, Report
from .severity import reconcile


def enrich_finding(finding: Finding) -> Finding:
    """Enrich a single finding in place and return it."""
    techniques = list(finding.attack_techniques)
    for t in map_techniques(finding):
        if t not in techniques:
            techniques.append(t)
    finding.attack_techniques = techniques

    finding.severity = reconcile(finding.severity, finding.cvss_score)
    return finding


def enrich_report(report: Report) -> Report:
    """Enrich every finding in a report and return it."""
    report.findings = [enrich_finding(f) for f in report.findings]
    return report
