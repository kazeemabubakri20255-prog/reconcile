# reconcile-enrich

The Python enrichment and reporting layer for [Reconcile](../README.md).

It reads the normalized findings JSON produced by the Go engine, enriches each
finding (CVSS, CVE, MITRE ATT&CK, and blue-team detection guidance), and renders
the finished report.
