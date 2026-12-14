"""Tests for the blue-team knowledge base and its wiring into enrichment."""

from __future__ import annotations

from reconcile_enrich.enrich import enrich_finding
from reconcile_enrich.kb import guidance
from reconcile_enrich.models import Evidence, Finding, Severity, SourceTool, Target


def make_finding(**kw) -> Finding:
    base = dict(
        id="x",
        title="Test",
        severity=Severity.info,
        target=Target(host="h"),
        evidence=[Evidence(source_tool=SourceTool.nuclei, reference="t")],
    )
    base.update(kw)
    return Finding(**base)


def test_technique_guidance_is_specific():
    f = make_finding(attack_techniques=["T1190"])
    detection, remediation = guidance(f)
    assert detection and "WAF" in detection
    assert remediation and "Patch" in remediation


def test_open_service_fallback():
    # A plain open service with no technique gets the attack-surface guidance.
    f = make_finding(title="Open mysql service on 3306/tcp", target=Target(host="h", service="mysql"))
    detection, remediation = guidance(f)
    assert detection and "attack surface" in detection
    assert remediation and "exposed" in remediation


def test_default_guidance_always_returned():
    # Nothing matches -> the safe default, never empty.
    f = make_finding(title="Something unusual")
    detection, remediation = guidance(f)
    assert detection is not None
    assert remediation is not None


def test_enrich_populates_detection_and_remediation():
    f = make_finding(title="Apache Path Traversal", tags=["lfi", "rce"], cwe_ids=["CWE-22"])
    enrich_finding(f)
    assert "T1190" in f.attack_techniques
    assert f.detection is not None
    assert f.remediation is not None


def test_web_application_cwes_get_specific_guidance():
    from reconcile_enrich.kb import guidance
    from reconcile_enrich.models import Finding

    cases = {
        "CWE-79": "onerror=",
        "CWE-1004": "HttpOnly",
        "CWE-1104": "software composition analysis",
        "CWE-523": "Strict-Transport-Security",
    }
    for cwe, expected in cases.items():
        finding = Finding.model_validate(
            {
                "id": "x",
                "title": "t",
                "severity": "low",
                "target": {"host": "web.example.com"},
                "evidence": [{"source_tool": "burp", "reference": "r"}],
                "cwe_ids": [cwe],
            }
        )
        detection, remediation = guidance(finding)
        assert expected in detection, cwe
        assert remediation and "Review the affected component" not in remediation, cwe
