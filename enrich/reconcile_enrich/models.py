"""The Finding model, mirrored from schema/finding.schema.json.

This is the Python side of the shared contract. The Go engine produces JSON
that conforms to the schema; these Pydantic models parse and validate it, so a
drift between the two sides fails loudly instead of silently corrupting a
report.
"""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"

    @property
    def rank(self) -> int:
        """Sortable weight, highest severity first (critical = 5)."""
        return {
            Severity.critical: 5,
            Severity.high: 4,
            Severity.medium: 3,
            Severity.low: 2,
            Severity.info: 1,
        }[self]


class SourceTool(str, Enum):
    nmap = "nmap"
    nuclei = "nuclei"
    burp = "burp"
    zap = "zap"


class Target(BaseModel):
    host: str
    port: int | None = None
    protocol: str | None = None
    service: str | None = None
    url: str | None = None


class Evidence(BaseModel):
    source_tool: SourceTool
    reference: str
    detail: str | None = None


class Finding(BaseModel):
    id: str
    title: str
    severity: Severity
    target: Target
    description: str = ""
    evidence: list[Evidence] = Field(default_factory=list)
    cve_ids: list[str] = Field(default_factory=list)
    cwe_ids: list[str] = Field(default_factory=list)
    attack_techniques: list[str] = Field(default_factory=list)
    cvss_score: float | None = None
    cvss_vector: str | None = None
    remediation: str | None = None
    detection: str | None = None
    tags: list[str] = Field(default_factory=list)


class Report(BaseModel):
    schema_version: str
    generated_by: str
    findings: list[Finding] = Field(default_factory=list)
