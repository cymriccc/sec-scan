# Security Policy

## Supported Versions

Only the latest release and `main` branch of `sec-scan` receive active security updates and patches.

| Version | Supported |
| :--- | :--- |
| `main` / Latest Release | Yes |
| Older Commits | No |

## Reporting a Vulnerability

Please do **not** open public GitHub issues for suspected security vulnerabilities, command injection vectors, or parser bypasses.

Instead, report vulnerabilities privately through **GitHub Security Advisories** ("Report a vulnerability" under the **Security** tab of `cymriccc/sec-scan`) with:
- A clear description of the vulnerability and potential impact.
- The exact CLI flags or target response payload required to reproduce the issue.
- Your Go version and operating system details.

Reports are acknowledged within 48 hours, with coordinated fixes prioritized ahead of public disclosure.

## Safe Usage Disclaimer

`sec-scan` performs non-destructive HTTP/TLS/DNS checks, but you should only run scans against domains and infrastructure you own or have explicit authorization to audit.
