# Security Assessment Report

_Generated 2026-12-13 00:57 UTC · reconcile-engine/0.1.0 · schema 1.0_

## Summary

**6 findings across 2 host(s).**

| Severity | Count |
| --- | --- |
| Critical | 1 |
| High | 0 |
| Medium | 0 |
| Low | 1 |
| Info | 4 |

## Findings overview

| # | Severity | Finding | Target | CVEs | ATT&CK |
| --- | --- | --- | --- | --- | --- |
| 1 | CRITICAL | Apache 2.4.49 Path Traversal / RCE | `web.example.com:443` | CVE-2021-41773, CVE-2021-42013 | T1190 |
| 2 | LOW | MySQL Native Password Authentication Exposed | `10.10.10.6:3306` | — | — |
| 3 | INFO | Open mysql service on 3306/tcp | `10.10.10.6:3306` | — | — |
| 4 | INFO | Open http service on 80/tcp | `web.example.com:80` | — | — |
| 5 | INFO | Open ssh service on 22/tcp | `web.example.com:22` | — | T1133 |
| 6 | INFO | TLS Version Detection | `web.example.com:443` | — | — |

## Details

### 1. Apache 2.4.49 Path Traversal / RCE — CRITICAL

- **Target:** `web.example.com:443` (https) — https://web.example.com/cgi-bin/.%2e/.%2e/.%2e/etc/passwd
- **CVSS:** 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`)- **CVEs:** CVE-2021-41773, CVE-2021-42013
- **CWEs:** CWE-22
- **ATT&CK:** T1190 (Exploit Public-Facing Application)Apache HTTP Server 2.4.49 is vulnerable to path traversal and remote code execution via a crafted request.
**Evidence**
- `nmap` port-scan — Apache httpd 2.4.49- `nmap` script:ssl-enum-ciphers — TLSv1.0 supported; weak ciphers present- `nmap` script:vulners — CVE-2021-41773   7.5   https://vulners.com/cve/CVE-2021-41773
  CVE-2021-42013   7.5- `nuclei` CVE-2021-41773 — matched at https://web.example.com/cgi-bin/.%2e/.%2e/.%2e/etc/passwd**Detection.** Watch web server and WAF logs for the exploit's signature. For path traversal that means requests carrying ../ or encoded ..%2f and %2e sequences, especially against cgi-bin, admin, or API paths; for injection, unusual payloads in parameters. Alert on bursts of 4xx/5xx from one source and on any 200 response to a request that reaches a file outside the web root. These map to ATT&CK T1190 (Exploit Public-Facing Application).
**Remediation.** Patch the affected software to a fixed version and remove or disable the vulnerable component if it isn't needed (for CVE-2021-41773, move off Apache 2.4.49 and disable mod_cgi where unused). Put the service behind a WAF with the matching rule enabled, enforce least privilege on the web server's filesystem access, and re-test to confirm the exploit no longer succeeds.
---
### 2. MySQL Native Password Authentication Exposed — LOW

- **Target:** `10.10.10.6:3306` — 10.10.10.6:3306
The MySQL server exposes native password authentication to the network.
**Evidence**
- `nuclei` mysql-native-password — matched at 10.10.10.6:3306**Detection.** Ensure logs from the affected host and service are collected centrally so this issue can be monitored, and add an alert for access patterns that are abnormal for this asset.
**Remediation.** Review the affected component against the vendor's hardening guidance, apply the relevant fix or configuration change, and re-test to confirm the issue is resolved.
---
### 3. Open mysql service on 3306/tcp — INFO

- **Target:** `10.10.10.6:3306` (mysql)
Nmap found an open mysql service on port 3306/tcp of 10.10.10.6.
**Evidence**
- `nmap` port-scan — MySQL 5.7.33**Detection.** Treat this as attack surface: monitor connection volume and source diversity to the port, since a spike or scanning from new sources is an early sign of targeting. Make sure the service's own logs are shipped to your SIEM so authentication and errors are visible.
**Remediation.** Confirm the service genuinely needs to be exposed. If not, firewall it off or bind it to localhost or an internal interface. If it does, keep it patched and place it behind network controls such as an IP allowlist or VPN.
---
### 4. Open http service on 80/tcp — INFO

- **Target:** `web.example.com:80` (http)
Nmap found an open http service on port 80/tcp of 10.10.10.5.
**Evidence**
- `nmap` port-scan — Apache httpd 2.4.49- `nmap` script:http-server-header — Apache/2.4.49 (Unix)**Detection.** Treat this as attack surface: monitor connection volume and source diversity to the port, since a spike or scanning from new sources is an early sign of targeting. Make sure the service's own logs are shipped to your SIEM so authentication and errors are visible.
**Remediation.** Confirm the service genuinely needs to be exposed. If not, firewall it off or bind it to localhost or an internal interface. If it does, keep it patched and place it behind network controls such as an IP allowlist or VPN.
---
### 5. Open ssh service on 22/tcp — INFO

- **Target:** `web.example.com:22` (ssh)
- **ATT&CK:** T1133 (External Remote Services)Nmap found an open ssh service on port 22/tcp of 10.10.10.5.
**Evidence**
- `nmap` port-scan — OpenSSH 8.2p1 Ubuntu protocol 2.0**Detection.** Alert on remote-service logins from new geographies, at odd hours, or following repeated failures (a brute-force pattern). For SSH, monitor auth.log / journald for Accepted and Failed entries; for RDP, Windows Event IDs 4624 and 4625. Flag any successful login that arrives right after a run of failures. Maps to ATT&CK T1133 (External Remote Services).
**Remediation.** Restrict the service to a VPN or an IP allowlist rather than exposing it to the whole internet. Require key-based or MFA authentication, disable password and root login where possible, and rate-limit or fail2ban repeated attempts.
---
### 6. TLS Version Detection — INFO

- **Target:** `web.example.com:443` — web.example.com:443
Detected the TLS protocol versions supported by the server.
**Evidence**
- `nuclei` tls-version — matched at web.example.com:443**Detection.** Ensure logs from the affected host and service are collected centrally so this issue can be monitored, and add an alert for access patterns that are abnormal for this asset.
**Remediation.** Review the affected component against the vendor's hardening guidance, apply the relevant fix or configuration change, and re-test to confirm the issue is resolved.
---
