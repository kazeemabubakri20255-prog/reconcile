#!/usr/bin/env bash
#
# reconcile-report.sh — run the whole Reconcile pipeline in one command:
#   scanner output  ->  ingest + dedupe (Go)  ->  enrich (Python)  ->  report
#
# Usage:
#   scripts/reconcile-report.sh --nmap scan.xml --nuclei scan.jsonl --burp issues.xml --zap zap.json -o report.html
#   scripts/reconcile-report.sh --nmap scan.xml -o findings.sarif --anchor scans/scan.xml   # SARIF for GitHub
#
# At least one of --nmap / --nuclei / --burp / --zap is required. The output format is inferred
# from the -o extension (.html, .md or .sarif). --anchor (SARIF only) attaches every
# result to a repository file so GitHub code scanning can show it.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENGINE="$ROOT/engine/reconcile"

NMAP=""
NUCLEI=""
BURP=""
ZAP=""
OUT="report.html"
ANCHOR=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --nmap)   NMAP="$2"; shift 2 ;;
    --nuclei) NUCLEI="$2"; shift 2 ;;
    --burp)   BURP="$2"; shift 2 ;;
    --zap)    ZAP="$2"; shift 2 ;;
    -o|--out) OUT="$2"; shift 2 ;;
    --anchor) ANCHOR="$2"; shift 2 ;;
    -h|--help)
      grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "$NMAP" && -z "$NUCLEI" && -z "$BURP" && -z "$ZAP" ]]; then
  echo "error: provide at least one of --nmap, --nuclei, --burp or --zap" >&2
  exit 1
fi

# Build the engine on first run.
if [[ ! -x "$ENGINE" ]]; then
  echo "building engine..." >&2
  ( cd "$ROOT/engine" && go build -o reconcile . )
fi

# Make the Python package importable straight from the clone (no install needed).
export PYTHONPATH="$ROOT/enrich:${PYTHONPATH:-}"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

INGEST_ARGS=()
[[ -n "$NMAP" ]]   && INGEST_ARGS+=(--nmap "$NMAP")
[[ -n "$NUCLEI" ]] && INGEST_ARGS+=(--nuclei "$NUCLEI")
[[ -n "$BURP" ]]   && INGEST_ARGS+=(--burp "$BURP")
[[ -n "$ZAP" ]]    && INGEST_ARGS+=(--zap "$ZAP")

"$ENGINE" ingest "${INGEST_ARGS[@]}" -o "$TMP/findings.json"
python3 -m reconcile_enrich.cli enrich --in "$TMP/findings.json" -o "$TMP/enriched.json"
RENDER_ARGS=(--in "$TMP/enriched.json" -o "$OUT")
[[ -n "$ANCHOR" ]] && RENDER_ARGS+=(--anchor "$ANCHOR")
python3 -m reconcile_enrich.cli render "${RENDER_ARGS[@]}"

echo "report written to $OUT"
