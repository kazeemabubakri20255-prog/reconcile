# Security Assessment Report

_Generated 2026-12-14 00:32 UTC · reconcile-engine/0.1.0 · schema 1.0_

## Summary

**10 findings across 2 host(s).**

| Severity | Count |
| --- | --- |
| Critical | 1 |
| High | 1 |
| Medium | 0 |
| Low | 3 |
| Info | 5 |

## Findings overview

| # | Severity | Finding | Target | CVEs | ATT&CK |
| --- | --- | --- | --- | --- | --- |
| 1 | CRITICAL | Apache 2.4.49 Path Traversal / RCE | `web.example.com:443` | CVE-2021-41773, CVE-2021-42013 | T1190 |
| 2 | HIGH | Cross-site scripting (reflected) | `web.example.com:443` | — | — |
| 3 | LOW | MySQL Native Password Authentication Exposed | `10.10.10.6:3306` | — | — |
| 4 | LOW | Cookie without HttpOnly flag set | `web.example.com:443` | — | — |
| 5 | LOW | Vulnerable JavaScript dependency | `web.example.com:443` | CVE-2020-11022, CVE-2020-11023 | — |
| 6 | INFO | Open mysql service on 3306/tcp | `10.10.10.6:3306` | — | — |
| 7 | INFO | Open http service on 80/tcp | `web.example.com:80` | — | — |
| 8 | INFO | Open ssh service on 22/tcp | `web.example.com:22` | — | T1133 |
| 9 | INFO | Strict transport security not enforced | `web.example.com:443` | — | — |
| 10 | INFO | TLS Version Detection | `web.example.com:443` | — | — |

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
### 2. Cross-site scripting (reflected) — HIGH

- **Target:** `web.example.com:443` — https://web.example.com/search
- **CWEs:** CWE-79, CWE-116
The value of the q request parameter is copied into the HTML document as plain text between tags. The payload <script>alert(1)</script> was submitted and returned unmodified.

Reflected cross-site scripting vulnerabilities arise when data is copied from a request and echoed into the application's immediate response in an unsafe way.
**Evidence**
- `burp` Cross-site scripting (reflected) — /search [q URL parameter] (confidence: certain)**Detection.** Search web server and WAF logs for script in parameters, raw or encoded: <script, %3Cscript, javascript: URLs and event handlers such as onerror= or onload=. If the site sends a Content-Security-Policy with a report-to or report-uri endpoint, collect those reports: a spike of blocked inline scripts on one page usually means someone is probing it. Alert when the same source tries many payload variants against one parameter.
**Remediation.** Validate input on arrival and HTML-encode user-controllable data when it is copied into responses.
---
### 3. MySQL Native Password Authentication Exposed — LOW

- **Target:** `10.10.10.6:3306` — 10.10.10.6:3306
The MySQL server exposes native password authentication to the network.
**Evidence**
- `nuclei` mysql-native-password — matched at 10.10.10.6:3306**Detection.** Ensure logs from the affected host and service are collected centrally so this issue can be monitored, and add an alert for access patterns that are abnormal for this asset.
**Remediation.** Review the affected component against the vendor's hardening guidance, apply the relevant fix or configuration change, and re-test to confirm the issue is resolved.
---
### 4. Cookie without HttpOnly flag set — LOW

- **Target:** `web.example.com:443` — https://web.example.com/login
- **CWEs:** CWE-16, CWE-1004
The following cookie was issued by the application and does not have the HttpOnly flag set:- session

If the HttpOnly attribute is set on a cookie, client-side JavaScript cannot read or modify it.
**Evidence**
- `burp` Cookie without HttpOnly flag set — /login (confidence: firm)**Detection.** Check Set-Cookie headers in proxy or load-balancer logs, or with a header scanner in CI, and alert when a session or authentication cookie is issued without HttpOnly. Treat a new cookie name appearing on login or session endpoints as a change to review.
**Remediation.** Set the HttpOnly flag on every cookie that scripts don't need.
---
### 5. Vulnerable JavaScript dependency — LOW

- **Target:** `web.example.com:443` — https://web.example.com/static/js/jquery-3.4.1.min.js
- **CVEs:** CVE-2020-11022, CVE-2020-11023
- **CWEs:** CWE-1104
We observed a vulnerable JavaScript library: jQuery 3.4.1, affected by CVE-2020-11022 and cve-2020-11023.

The use of third-party JavaScript libraries can introduce a range of DOM-based vulnerabilities.
**Evidence**
- `burp` Vulnerable JavaScript dependency — /static/js/jquery-3.4.1.min.js (confidence: tentative)**Detection.** Run software composition analysis in CI (npm audit, Dependabot or OWASP Dependency-Check) and fail builds that add a library with a known vulnerability. Keep an inventory (SBOM) of third-party code each site serves, so a new advisory can be matched to the sites that ship the affected version.
**Remediation.** Upgrade jQuery to 3.5.0 or later.

Develop a patch-management strategy for third-party components.
---
### 6. Open mysql service on 3306/tcp — INFO

- **Target:** `10.10.10.6:3306` (mysql)
Nmap found an open mysql service on port 3306/tcp of 10.10.10.6.
**Evidence**
- `nmap` port-scan — MySQL 5.7.33**Detection.** Treat this as attack surface: monitor connection volume and source diversity to the port, since a spike or scanning from new sources is an early sign of targeting. Make sure the service's own logs are shipped to your SIEM so authentication and errors are visible.
**Remediation.** Confirm the service genuinely needs to be exposed. If not, firewall it off or bind it to localhost or an internal interface. If it does, keep it patched and place it behind network controls such as an IP allowlist or VPN.
---
### 7. Open http service on 80/tcp — INFO

- **Target:** `web.example.com:80` (http)
Nmap found an open http service on port 80/tcp of 10.10.10.5.
**Evidence**
- `nmap` port-scan — Apache httpd 2.4.49- `nmap` script:http-server-header — Apache/2.4.49 (Unix)**Detection.** Treat this as attack surface: monitor connection volume and source diversity to the port, since a spike or scanning from new sources is an early sign of targeting. Make sure the service's own logs are shipped to your SIEM so authentication and errors are visible.
**Remediation.** Confirm the service genuinely needs to be exposed. If not, firewall it off or bind it to localhost or an internal interface. If it does, keep it patched and place it behind network controls such as an IP allowlist or VPN.
---
### 8. Open ssh service on 22/tcp — INFO

- **Target:** `web.example.com:22` (ssh)
- **ATT&CK:** T1133 (External Remote Services)Nmap found an open ssh service on port 22/tcp of 10.10.10.5.
**Evidence**
- `nmap` port-scan — OpenSSH 8.2p1 Ubuntu protocol 2.0**Detection.** Alert on remote-service logins from new geographies, at odd hours, or following repeated failures (a brute-force pattern). For SSH, monitor auth.log / journald for Accepted and Failed entries; for RDP, Windows Event IDs 4624 and 4625. Flag any successful login that arrives right after a run of failures. Maps to ATT&CK T1133 (External Remote Services).
**Remediation.** Restrict the service to a VPN or an IP allowlist rather than exposing it to the whole internet. Require key-based or MFA authentication, disable password and root login where possible, and rate-limit or fail2ban repeated attempts.
---
### 9. Strict transport security not enforced — INFO

- **Target:** `web.example.com:443` — https://web.example.com/
- **CWEs:** CWE-523
The application fails to prevent users from connecting to it over unencrypted connections.
**Evidence**
- `burp` Strict transport security not enforced — / (confidence: certain)**Detection.** Watch for plain-HTTP requests that reach login or account pages instead of being redirected, in access logs for port 80. Monitor the site's response headers from outside, for example with a scheduled header scan, and alert if Strict-Transport-Security disappears or its max-age drops.
**Remediation.** Send the Strict-Transport-Security header on every HTTPS response.
---
### 10. TLS Version Detection — INFO

- **Target:** `web.example.com:443` — web.example.com:443
Detected the TLS protocol versions supported by the server.
**Evidence**
- `nuclei` tls-version — matched at web.example.com:443**Detection.** Ensure logs from the affected host and service are collected centrally so this issue can be monitored, and add an alert for access patterns that are abnormal for this asset.
**Remediation.** Review the affected component against the vendor's hardening guidance, apply the relevant fix or configuration change, and re-test to confirm the issue is resolved.
---
