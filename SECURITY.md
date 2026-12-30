# Security policy

## Reporting a vulnerability

Please report security problems privately: **Security → Report a vulnerability** on this repository, or
email kazeemabubakri20255@gmail.com. Don't open a public issue. You should hear back within a week.

## What counts

Reconcile reads scan files that may come from other people or from the systems being tested, so treat
every input as untrusted. In scope:

- A crafted Nmap, Nuclei, Burp or ZAP file that makes the engine read local files, crash, hang or use
  unbounded memory.
- Script injection: anything from a scan file that runs as code when the HTML report is opened.
- Data that should stay out of reports getting in, such as Burp request and response bodies or ZAP
  evidence values (both can hold session tokens).
- A finding being dropped or merged into an unrelated one during deduplication.

Out of scope: vulnerabilities in the scanners themselves, or in the systems they scanned.

## How it's checked

CI runs govulncheck on the Go engine and pip-audit on the Python layer on every push and once a week,
alongside CodeQL. Dependabot proposes dependency updates weekly.
