# Reconcile

**Turn the raw output of your security scanners into one clean, deduplicated,
enriched report — with a blue-team detection section for every finding.**

Pentesters spend hours after an engagement stitching together Nmap, Nuclei and
Burp output by hand, chasing down CVE and CVSS details, and writing the same
remediation advice again and again. Reconcile does that assembly line
automatically:

```
  nmap.xml  ─┐
  nuclei.json ┼──▶  [ Go engine ]  ──▶  findings.json  ──▶  [ Python layer ]  ──▶  report.html
  burp.xml  ─┘        ingest           (shared contract)      enrich + render
                      normalize
                      deduplicate
```

## Why two languages

Reconcile is split along the line where each language is genuinely the better
tool for the job:

- **The engine is Go.** Ingesting and normalizing scan files is I/O-heavy and
  benefits from Go's concurrency, and the result compiles to a single static
  binary a tester can drop onto any box with no runtime to install. It is also
  the same language Nuclei itself is written in.
- **The enrichment layer is Python.** Mapping findings to CVSS, CVE and MITRE
  ATT&CK, maintaining the curated blue-team knowledge base, and rendering the
  report all lean on Python's ecosystem and templating.

The two halves never share memory. They communicate through a single, versioned
JSON contract — [`schema/finding.schema.json`](schema/finding.schema.json) — so
each side can be built, tested and reasoned about on its own.

## The normalized Finding

Every scanner describes an issue differently. Reconcile melts them all into one
shape (see the schema for the full definition):

| Field | Meaning |
| --- | --- |
| `id` | Stable signature used to merge duplicate findings across tools |
| `severity` | `critical` / `high` / `medium` / `low` / `info` |
| `target` | host, and optionally port / protocol / service / url |
| `evidence` | one entry per tool that reported the issue |
| `cve_ids`, `cwe_ids`, `attack_techniques`, `cvss_score` | enrichment (Python) |
| `detection` | blue-team guidance: how a SOC catches this (Python) |

## Roadmap

- [x] **Phase 1 — Skeleton + Finding schema** · shared contract, Go + Python scaffolds
- [ ] **Phase 2 — Ingest + normalize** · Nmap XML and Nuclei JSON parsers
- [ ] **Phase 3 — Dedupe engine** · merge findings reported by more than one tool
- [ ] **Phase 4 — Enrich** · CVSS, CVE and MITRE ATT&CK mapping
- [ ] **Phase 5 — Blue-team knowledge base** · curated detection + remediation
- [ ] **Phase 6 — Render** · Markdown → polished HTML report (optional PDF)
- [ ] **Phase 7 — Polish** · architecture diagram, sample report, demo

## Layout

```
reconcile/
├── schema/          shared JSON contract (source of truth)
├── engine/          Go: ingest, normalize, deduplicate
└── enrich/          Python: enrich, knowledge base, render
```

## License

MIT
