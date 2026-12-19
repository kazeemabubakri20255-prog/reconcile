# Reconcile

[![CI](https://github.com/kazeemabubakri20255-prog/reconcile/actions/workflows/ci.yml/badge.svg)](https://github.com/kazeemabubakri20255-prog/reconcile/actions/workflows/ci.yml)

**Turn the raw output of your security scanners into one clean, deduplicated,
enriched report — with a MITRE ATT&CK mapping and a blue-team detection section
for every finding.**

Pentesters spend hours after an engagement stitching together Nmap, Nuclei,
Burp and ZAP output by hand, chasing down CVE and CVSS details, and writing the same
remediation advice again and again. Reconcile does that assembly line
automatically:

```
  nmap.xml  ─┐
  nuclei.json ┤
  burp.xml   ├──▶  [ Go engine ]  ──▶  findings.json  ──▶  [ Python layer ]  ──▶  report.html
  zap.json  ─┘        ingest           (shared contract)      enrich + render
                      normalize
                      deduplicate
```

The engine reads **Nmap XML**, **Nuclei JSON**, **Burp Suite issue XML** and **ZAP's Traditional JSON report**.

## What the report looks like

Four raw scan files in, one report out. The sample below is generated from the
fictional scans in [`samples/scans/`](samples/scans) — the same vulnerability
reported by both Nmap and Nuclei is merged into a single finding that keeps the
highest severity and the evidence from both tools, and Burp's web findings sit
under the same host even though Nmap named it by IP. Burp and ZAP both flag the
same outdated jQuery under different names; the shared CVEs make it one finding.

![Reconcile report preview](docs/report-preview.png)

See the full output: [`samples/report.html`](samples/report.html) ·
[`samples/report.md`](samples/report.md)

## Quickstart

```bash
# 1. Build the Go engine and install the Python layer's dependencies
make build
pip install -r enrich/requirements.txt   # or: pip install pydantic typer jinja2

# 2. Run the whole pipeline in one command
./scripts/reconcile-report.sh \
    --nmap samples/scans/nmap-sample.xml \
    --nuclei samples/scans/nuclei-sample.jsonl \
    --burp samples/scans/burp-sample.xml \
    --zap samples/scans/zap-sample.json \
    -o report.html
```

Or run it on the bundled samples with a single target:

```bash
make demo        # writes samples/report.html
```

## How it works, step by step

Each stage can also be run on its own:

```bash
# Ingest + deduplicate (Go) -> normalized findings JSON
engine/reconcile ingest --nmap scan.xml --nuclei scan.jsonl --burp issues.xml --zap zap.json -o findings.json

# Enrich with ATT&CK + reconciled severity + blue-team guidance (Python)
reconcile-enrich enrich --in findings.json -o enriched.json

# Render a polished HTML (or Markdown) report
reconcile-enrich render --in enriched.json -o report.html
```

## Why two languages

Reconcile is split along the line where each language is genuinely the better
tool for the job:

- **The engine is Go.** Ingesting and normalizing scan files is I/O-heavy and
  benefits from Go's concurrency, and the result compiles to a single static
  binary a tester can drop onto any box with no runtime to install. It is also
  the same language Nuclei itself is written in.
- **The enrichment layer is Python.** Mapping findings to MITRE ATT&CK,
  maintaining the curated blue-team knowledge base, and rendering the report all
  lean on Python's ecosystem and templating.

The two halves never share memory. They communicate through a single, versioned
JSON contract — [`schema/finding.schema.json`](schema/finding.schema.json) — so
each side can be built, tested and reasoned about on its own.

## What makes a finding

Every scanner describes an issue differently. Reconcile melts them all into one
shape:

| Field | Meaning |
| --- | --- |
| `id` | Stable signature used to merge duplicate findings across tools |
| `severity` | `critical` / `high` / `medium` / `low` / `info` (reconciled against CVSS) |
| `target` | host, and optionally port / protocol / service / url |
| `evidence` | one entry per tool that reported the issue |
| `cve_ids`, `cwe_ids`, `attack_techniques`, `cvss_score` | enrichment |
| `detection` | blue-team guidance: how a SOC catches this |
| `remediation` | how to fix it |

### Design choices worth calling out

- **Dedup is precise, not aggressive.** Findings merge only when they share a
  host *and* either a CVE or the identical check — so two different issues on the
  same port are never collapsed into one, which would hide a finding.
- **Hosts are canonicalized.** A box reported as `web.example.com` by one tool
  and `10.10.10.5` by another is recognized as the same host (via hostname/IP
  links captured during the scan) and shown under one name.
- **Enrichment is deterministic.** ATT&CK mappings and detection guidance come
  from curated, versioned data files ([`attack_map.json`](enrich/reconcile_enrich/data/attack_map.json),
  [`knowledge_base.json`](enrich/reconcile_enrich/data/knowledge_base.json)) —
  not from an LLM guessing CVE numbers at report time.
- **Untrusted scan text is escaped** in the HTML report, so a crafted hostname
  or banner can't inject markup.
- **Scanner guidance is kept.** When a tool supplies its own remediation (Burp
  and ZAP usually do), that text is used; the knowledge base fills in only what's missing.

### SARIF and GitHub code scanning

Give the output a `.sarif` extension to get SARIF 2.1.0 instead of a report:

```bash
./scripts/reconcile-report.sh --nmap scan.xml --burp issues.xml -o findings.sarif
```

Each finding becomes a result with its severity as the SARIF level and a `security-severity`
(the CVSS score when there is one), CWE and ATT&CK tags, and the remediation and detection
guidance as the rule's help text. Findings sharing a CVE share a rule, and the engine's stable
finding ID is the fingerprint, so an alert tracks the same issue from one scan to the next.

The location is the finding's URL (or `host:port`). GitHub code scanning only shows alerts
attached to a file in the repository, so for GitHub pass `--anchor` with a file you've committed,
such as the scan itself; the real target stays in the message and properties:

```yaml
- run: ./scripts/reconcile-report.sh --nmap scans/staging.xml -o reconcile.sarif --anchor scans/staging.xml
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: reconcile.sarif
```

### Burp Suite input

Export issues from Burp Suite Professional with **Report selected issues → XML**
(or **Export issue data** in Burp Suite DAST). Reconcile reads each issue's name,
host, path, location, severity, confidence, advisory text and CWE classifications.

- Issues marked **False positive** in Burp are skipped.
- Burp's **confidence** is kept as a tag (`confidence:tentative`) and shown with the evidence.
- **Requests and responses are never read**, because they often carry session
  cookies and tokens that don't belong in a report.
- The XML is parsed with Go's `encoding/xml`, which never resolves external
  entities, so a malicious export can't read local files (a test covers this).

### ZAP input

ZAP is the free, open-source alternative to Burp. Reconcile reads its **Traditional JSON report**:
what `zap-baseline.py`, `zap-full-scan.py` and `zap-api-scan.py` write with `-J`, or the
"Traditional JSON Report" template in the desktop app and the Automation Framework.

```bash
docker run --rm -v "$PWD:/zap/wrk" ghcr.io/zaproxy/zaproxy:stable \
    zap-baseline.py -t https://staging.example.com -J zap.json
./scripts/reconcile-report.sh --zap zap.json -o report.html
```

- ZAP groups results by **alert type**, so one finding covers every URL an alert fired on. The
  evidence lists the first five (`seen on 14 URLs: GET https://…, … and 9 more`).
- Risk `3/2/1/0` becomes high, medium, low and info. Alerts with confidence **False Positive** are
  skipped, and the confidence is kept as a tag (`confidence:high`), with the plugin ID (`zap-plugin:10038`).
- The CWE, ZAP's solution and its references are kept; CVEs in the alert text are extracted, so a
  ZAP finding merges with the same issue from Burp or Nuclei.
- **Each URL's `evidence` and `attack` values are never read.** For alerts like
  "Session Management Response Identified", the evidence is the session token itself.

## Tests

```bash
make test        # go vet + go test, then pytest
```

CI runs the Go tests, the Python tests on 3.11 to 3.13, and the whole pipeline on the sample scans.

## Roadmap

- [x] **Phase 1 — Skeleton + Finding schema** · shared contract, Go + Python scaffolds
- [x] **Phase 2 — Ingest + normalize** · Nmap XML and Nuclei JSON parsers
- [x] **Phase 3 — Dedupe engine** · merge findings reported by more than one tool
- [x] **Phase 4 — Enrich** · CVSS, CVE and MITRE ATT&CK mapping
- [x] **Phase 5 — Blue-team knowledge base** · curated detection + remediation
- [x] **Phase 6 — Render** · Markdown → polished HTML report
- [x] **Phase 7 — Polish** · sample report, one-command wrapper, docs
- [x] **Burp Suite XML ingest** · web findings with CWE mapping and Burp's own remediation
- [x] **ZAP Traditional JSON ingest** · grouped alerts, risk and confidence mapping, merges with Burp on shared CVEs
- [x] **SARIF 2.1.0 export** · for GitHub code scanning, validated against the schema in CI
- [ ] *Next:* live CVSS/EPSS backfill

## Layout

```
reconcile/
├── schema/          shared JSON contract (source of truth)
├── engine/          Go: ingest, normalize, deduplicate
├── enrich/          Python: enrich, knowledge base, render
├── scripts/         one-command pipeline wrapper
└── samples/         sample scans + generated report
```

## License

[MIT](LICENSE)
