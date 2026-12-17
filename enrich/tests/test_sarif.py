"""Tests for SARIF 2.1.0 output."""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from reconcile_enrich.cli import app
from reconcile_enrich.io import save_report
from reconcile_enrich.models import (
    Evidence,
    Finding,
    Report,
    Severity,
    SourceTool,
    Target,
)
from reconcile_enrich.render import infer_format, write
from reconcile_enrich.sarif import render_sarif


def finding(fid, title, severity, **kw) -> Finding:
    return Finding(
        id=fid,
        title=title,
        severity=severity,
        target=kw.pop("target", Target(host="web.example.com", port=443)),
        evidence=kw.pop(
            "evidence", [Evidence(source_tool=SourceTool.nuclei, reference="t")]
        ),
        **kw,
    )


def report() -> Report:
    return Report(
        schema_version="1.0",
        generated_by="reconcile-engine/test",
        findings=[
            finding(
                "info1",
                "Open ssh service on 22/tcp",
                Severity.info,
                target=Target(host="10.0.0.5", port=22),
            ),
            finding(
                "crit1",
                "Apache 2.4.49 Path Traversal",
                Severity.critical,
                target=Target(
                    host="web.example.com",
                    port=443,
                    url="https://web.example.com/cgi-bin/x",
                ),
                cve_ids=["CVE-2021-41773"],
                cwe_ids=["CWE-22"],
                attack_techniques=["T1190"],
                cvss_score=9.8,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                remediation="Upgrade Apache.",
                detection="Watch for ../ in requests.",
                evidence=[
                    Evidence(source_tool=SourceTool.nmap, reference="script:vulners"),
                    Evidence(source_tool=SourceTool.nuclei, reference="CVE-2021-41773"),
                ],
            ),
            finding(
                "xss1",
                "Cross-site scripting (reflected)",
                Severity.high,
                cwe_ids=["CWE-79"],
                tags=["confidence:certain"],
            ),
        ],
    )


def log() -> dict:
    return json.loads(render_sarif(report()))


def test_document_shape():
    doc = log()
    assert doc["version"] == "2.1.0"
    driver = doc["runs"][0]["tool"]["driver"]
    assert driver["name"] == "Reconcile"
    assert {r["id"] for r in driver["rules"]} == {
        "CVE-2021-41773",
        "RECONCILE-cross-site-scripting-reflected",
        "RECONCILE-open-ssh-service-on-22-tcp",
    }


def test_results_are_ordered_and_levelled_by_severity():
    results = log()["runs"][0]["results"]
    assert results[0]["ruleId"] == "CVE-2021-41773"
    assert [r["level"] for r in results] == ["error", "error", "note"]


def test_security_severity_prefers_cvss():
    rules = {r["id"]: r for r in log()["runs"][0]["tool"]["driver"]["rules"]}
    assert rules["CVE-2021-41773"]["properties"]["security-severity"] == "9.8"
    assert (
        rules["RECONCILE-cross-site-scripting-reflected"]["properties"][
            "security-severity"
        ]
        == "8.0"
    )
    assert (
        rules["RECONCILE-open-ssh-service-on-22-tcp"]["properties"]["security-severity"]
        == "0.0"
    )


def test_rules_carry_cwe_attack_tags_and_guidance():
    rule = next(
        r
        for r in log()["runs"][0]["tool"]["driver"]["rules"]
        if r["id"] == "CVE-2021-41773"
    )
    assert "external/cwe/cwe-22" in rule["properties"]["tags"]
    assert "attack/T1190" in rule["properties"]["tags"]
    assert "Upgrade Apache." in rule["help"]["markdown"]
    assert "Watch for ../" in rule["help"]["markdown"]
    assert rule["helpUri"] == "https://nvd.nist.gov/vuln/detail/CVE-2021-41773"


def test_target_is_the_location_and_evidence_is_kept():
    result = log()["runs"][0]["results"][0]
    loc = result["locations"][0]
    assert (
        loc["physicalLocation"]["artifactLocation"]["uri"]
        == "https://web.example.com/cgi-bin/x"
    )
    assert loc["logicalLocations"] == [{"name": "web.example.com", "kind": "host"}]
    assert result["message"]["text"].endswith("(reported by nmap, nuclei)")
    assert [e["tool"] for e in result["properties"]["evidence"]] == ["nmap", "nuclei"]
    assert result["properties"]["attack"][0]["id"] == "T1190"


def test_host_and_port_used_when_there_is_no_url():
    result = log()["runs"][0]["results"][-1]
    assert (
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        == "10.0.0.5:22"
    )


def test_anchor_points_every_result_at_a_repository_file():
    doc = json.loads(render_sarif(report(), anchor="scans/nmap.xml"))
    for result in doc["runs"][0]["results"]:
        phys = result["locations"][0]["physicalLocation"]
        assert phys == {
            "artifactLocation": {"uri": "scans/nmap.xml"},
            "region": {"startLine": 1},
        }
        assert result["properties"]["target"]  # the real target is still there


def test_fingerprints_are_the_stable_finding_ids():
    fps = [
        r["partialFingerprints"]["reconcileFindingId/v1"]
        for r in log()["runs"][0]["results"]
    ]
    assert fps == ["crit1", "xss1", "info1"]


def test_shared_rule_keeps_the_highest_severity():
    rep = report()
    rep.findings.append(
        finding(
            "crit2",
            "Apache 2.4.49 Path Traversal",
            Severity.medium,
            cve_ids=["CVE-2021-41773"],
            target=Target(host="other.example.com", port=443),
        )
    )
    doc = json.loads(render_sarif(rep))
    rules = [
        r
        for r in doc["runs"][0]["tool"]["driver"]["rules"]
        if r["id"] == "CVE-2021-41773"
    ]
    assert len(rules) == 1 and rules[0]["properties"]["security-severity"] == "9.8"
    assert sum(r["ruleId"] == "CVE-2021-41773" for r in doc["runs"][0]["results"]) == 2


@pytest.mark.parametrize(
    ("name", "fmt"),
    [
        ("r.sarif", "sarif"),
        ("r.SARIF.json", "sarif"),
        ("r.md", "md"),
        ("r.html", "html"),
        ("r", "html"),
    ],
)
def test_format_inferred_from_extension(name, fmt):
    assert infer_format(name) == fmt


def test_unknown_format_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="unknown format"):
        write(report(), tmp_path / "r.txt", fmt="pdf")


def test_cli_writes_sarif_with_anchor(tmp_path):
    src = tmp_path / "enriched.json"
    save_report(report(), src)
    out = tmp_path / "findings.sarif"
    result = CliRunner().invoke(
        app,
        ["render", "--in", str(src), "--out", str(out), "--anchor", "scans/burp.xml"],
    )
    assert result.exit_code == 0, result.output
    assert "(sarif)" in result.output
    doc = json.loads(out.read_text())
    assert (
        doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
            "artifactLocation"
        ]["uri"]
        == "scans/burp.xml"
    )
