"""Map a finding to MITRE ATT&CK techniques using a curated, versioned ruleset.

The mapping is deliberately conservative: a finding earns a technique only
where the link is well established (e.g. a path-traversal or SQL-injection flaw
on a public service maps to T1190, Exploit Public-Facing Application). The
ruleset lives in data/attack_map.json and is meant to be extended there, not in
code.
"""

from __future__ import annotations

import json
from functools import lru_cache
from importlib.resources import files

from .models import Finding


@lru_cache(maxsize=1)
def _attack_map() -> dict:
    raw = files("reconcile_enrich.data").joinpath("attack_map.json").read_text(encoding="utf-8")
    return json.loads(raw)


@lru_cache(maxsize=1)
def technique_names() -> dict[str, str]:
    """Technique id -> human-readable name, for later rendering."""
    raw = files("reconcile_enrich.data").joinpath("attack_techniques.json").read_text(encoding="utf-8")
    return json.loads(raw)


def map_techniques(finding: Finding) -> list[str]:
    """Return the ATT&CK technique ids this finding maps to, de-duplicated and
    in a stable order (CWE, then tag, then service, then title keyword)."""
    m = _attack_map()
    out: list[str] = []

    def add(ids: list[str]) -> None:
        for t in ids:
            if t not in out:
                out.append(t)

    by_cwe = m["by_cwe"]
    for cwe in finding.cwe_ids:
        add(by_cwe.get(cwe.upper(), []))

    by_tag = m["by_tag"]
    for tag in finding.tags:
        add(by_tag.get(tag.lower(), []))

    if finding.target.service:
        add(m["by_service"].get(finding.target.service.lower(), []))

    title = finding.title.lower()
    for keyword, ids in m["by_title_keyword"].items():
        if keyword in title:
            add(ids)

    return out
