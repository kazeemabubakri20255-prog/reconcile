"""Enrich normalized findings: ATT&CK techniques, severity, blue-team guidance."""

from __future__ import annotations

from .attack import map_techniques
from .kb import guidance
from .models import Finding, Report
from .severity import reconcile


def enrich_finding(finding: Finding) -> Finding:
    """Enrich a single finding in place and return it.

    Order matters: ATT&CK techniques are assigned first, because the knowledge
    base keys its detection/remediation guidance on them.
    """
    techniques = list(finding.attack_techniques)
    for t in map_techniques(finding):
        if t not in techniques:
            techniques.append(t)
    finding.attack_techniques = techniques

    finding.severity = reconcile(finding.severity, finding.cvss_score)

    detection, remediation = guidance(finding)
    if finding.detection is None:
        finding.detection = detection
    if finding.remediation is None:
        finding.remediation = remediation

    return finding


def enrich_report(report: Report) -> Report:
    """Enrich every finding in a report and return it."""
    report.findings = [enrich_finding(f) for f in report.findings]
    return report
