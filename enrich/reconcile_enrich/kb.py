"""Blue-team knowledge base: curated detection + remediation guidance.

For each finding this returns how a SOC detects the issue and how to fix it,
taken from a versioned, human-written store (data/knowledge_base.json) rather
than generated at runtime. The guidance is picked most-specific-first: ATT&CK
technique, then CWE, tag, service, any open service, then a safe default.
"""

from __future__ import annotations

import json
from functools import lru_cache
from importlib.resources import files

from .models import Finding


@lru_cache(maxsize=1)
def _entries() -> list[dict]:
    raw = files("reconcile_enrich.data").joinpath("knowledge_base.json").read_text(encoding="utf-8")
    return json.loads(raw)["entries"]


def _by_key(key: str, value: str) -> dict | None:
    for e in _entries():
        if e.get(key) == value:
            return e
    return None


def _by_flag(flag: str) -> dict | None:
    for e in _entries():
        if e.get(flag) is True:
            return e
    return None


def guidance(finding: Finding) -> tuple[str | None, str | None]:
    """Return (detection, remediation) for a finding, choosing the most
    specific matching knowledge-base entry."""
    entry: dict | None = None

    for tech in finding.attack_techniques:
        if (entry := _by_key("technique", tech)):
            break
    if entry is None:
        for cwe in finding.cwe_ids:
            if (entry := _by_key("cwe", cwe.upper())):
                break
    if entry is None:
        for tag in finding.tags:
            if (entry := _by_key("tag", tag.lower())):
                break
    if entry is None and finding.target.service:
        entry = _by_key("service", finding.target.service.lower())
    if entry is None and finding.target.service:
        entry = _by_flag("any_service")
    if entry is None:
        entry = _by_flag("default")

    if entry is None:
        return None, None
    return entry.get("detection"), entry.get("remediation")
