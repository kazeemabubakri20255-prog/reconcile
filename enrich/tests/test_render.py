"""Tests for the report renderer (HTML + Markdown)."""

from __future__ import annotations

from reconcile_enrich.models import Evidence, Finding, Report, Severity, SourceTool, Target
from reconcile_enrich.render import _summary, render_html, render_markdown


def sample_report() -> Report:
    return Report(
        schema_version="1.0",
        generated_by="test",
        findings=[
            Finding(
                id="a",
                title="SQL Injection",
                severity=Severity.critical,
                target=Target(host="web.example.com", port=443, service="https"),
                description="A SQL injection flaw.",
                evidence=[Evidence(source_tool=SourceTool.nuclei, reference="sqli-template")],
                cve_ids=["CVE-2024-0001"],
                attack_techniques=["T1190"],
                cvss_score=9.1,
                detection="Watch WAF logs for injection payloads.",
                remediation="Use parameterized queries.",
            ),
            Finding(
                id="b",
                title="Open ssh service on 22/tcp",
                severity=Severity.info,
                target=Target(host="10.0.0.9", port=22, service="ssh"),
                evidence=[Evidence(source_tool=SourceTool.nmap, reference="port-scan")],
            ),
        ],
    )


def test_summary_counts():
    s = _summary(sample_report())
    assert s["total"] == 2
    assert s["counts"]["critical"] == 1
    assert s["counts"]["info"] == 1
    assert s["hosts"] == 2


def test_html_has_core_content():
    html = render_html(sample_report())
    assert "Security Assessment Report" in html
    assert "SQL Injection" in html
    assert "sev-critical" in html
    assert "Watch WAF logs" in html
    assert "T1190" in html
    assert "Exploit Public-Facing Application" in html  # technique name resolved


def test_markdown_has_core_content():
    md = render_markdown(sample_report())
    assert md.startswith("# Security Assessment Report")
    assert "SQL Injection" in md
    assert "**Remediation.**" in md


def test_html_escapes_untrusted_scan_data():
    r = Report(
        schema_version="1.0",
        generated_by="test",
        findings=[
            Finding(
                id="x",
                title="XSS probe",
                severity=Severity.low,
                target=Target(host="h"),
                evidence=[
                    Evidence(
                        source_tool=SourceTool.nuclei,
                        reference="t",
                        detail="<script>alert(1)</script>",
                    )
                ],
            )
        ],
    )
    html = render_html(r)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
