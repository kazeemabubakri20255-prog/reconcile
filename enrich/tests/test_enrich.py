"""Tests for the enrichment layer: ATT&CK mapping and severity reconciliation."""

from __future__ import annotations

from reconcile_enrich.attack import map_techniques
from reconcile_enrich.enrich import enrich_finding, enrich_report
from reconcile_enrich.models import Evidence, Finding, Report, Severity, SourceTool, Target
from reconcile_enrich.severity import cvss_to_severity, reconcile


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


def test_path_traversal_maps_to_t1190():
    f = make_finding(
        title="Apache 2.4.49 Path Traversal / RCE",
        cwe_ids=["CWE-22"],
        tags=["lfi", "rce"],
    )
    assert map_techniques(f) == ["T1190"]


def test_open_ssh_maps_to_external_remote_services():
    f = make_finding(title="Open ssh service on 22/tcp", target=Target(host="h", service="ssh"))
    assert map_techniques(f) == ["T1133"]


def test_unmapped_finding_gets_no_technique():
    f = make_finding(title="TLS Version Detection", tags=["ssl", "tls"])
    assert map_techniques(f) == []


def test_cvss_bands():
    assert cvss_to_severity(9.8) is Severity.critical
    assert cvss_to_severity(7.5) is Severity.high
    assert cvss_to_severity(5.0) is Severity.medium
    assert cvss_to_severity(2.1) is Severity.low
    assert cvss_to_severity(0.0) is Severity.info


def test_severity_is_raised_to_match_cvss():
    # A low-rated finding carrying a 9.8 CVSS should become critical.
    assert reconcile(Severity.low, 9.8) is Severity.critical


def test_severity_is_never_lowered():
    # A critical finding with a mild CVSS stays critical.
    assert reconcile(Severity.critical, 5.0) is Severity.critical


def test_enrich_finding_sets_both():
    f = make_finding(
        title="SQL Injection",
        severity=Severity.low,
        tags=["sqli"],
        cvss_score=9.1,
    )
    enrich_finding(f)
    assert "T1190" in f.attack_techniques
    assert f.severity is Severity.critical


def test_enrich_report_roundtrip():
    report = Report(
        schema_version="1.0",
        generated_by="test",
        findings=[make_finding(title="SQL Injection", tags=["sqli"], cvss_score=9.1)],
    )
    enriched = enrich_report(report)
    assert enriched.findings[0].attack_techniques == ["T1190"]
    assert enriched.findings[0].severity is Severity.critical
