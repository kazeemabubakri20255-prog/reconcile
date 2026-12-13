"""Reconcile a finding's severity against its CVSS score.

Scanners disagree: Nmap might flag an issue as info that Nuclei (or the CVSS
base score) rates critical. We trust the evidence and never *lower* a severity a
tool reported, but we *raise* it to match the CVSS band when the score is higher.
"""

from __future__ import annotations

from .models import Severity


def cvss_to_severity(score: float) -> Severity:
    """Map a CVSS v3 base score to a severity band (FIRST/NVD bands)."""
    if score >= 9.0:
        return Severity.critical
    if score >= 7.0:
        return Severity.high
    if score >= 4.0:
        return Severity.medium
    if score > 0.0:
        return Severity.low
    return Severity.info


def reconcile(current: Severity, cvss: float | None) -> Severity:
    """Return the higher of the reported severity and the CVSS-derived band."""
    if cvss is None:
        return current
    derived = cvss_to_severity(cvss)
    return current if current.rank >= derived.rank else derived
