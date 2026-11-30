# ASM validation report — `<domain>`

| | |
|---|---|
| **Domain** | `<domain>` |
| **Authorisation** | Who authorised, where documented (ticket / email / contract ref) |
| **Scan ID(s)** | `scan-…` (from `scan_runs`) |
| **Approved by / at** | `<name>` / `<timestamp>` (chat message `APPROVE <domain>`) |
| **Scan window** | start – end (UTC) |
| **Scanner** | host/IP, tool versions (`asm-selfcheck.sh`), Nuclei templates version |
| **Profile** | brute force on/off · nmap ports · Nuclei severity/exclusions (from `asm.conf`) |

> Start from the auto-generated facts: `python3 scripts/generate_report.py <domain> > reports/<domain>.md`
> then add the sections below by hand.

## 1. Executive summary
Verdict (`EXPOSED` / `LIMITED_EXPOSURE` / `INTERNET_FACING_ONLY` / `NO_EXPOSURE_FOUND`) in one sentence, then the 2–5 reasons.

## 2. Discovered assets
Counts (hostnames, live, resolved-only, unresolved, new vs known) and a table of live hosts (host, IP, HTTP status/title, tech).
Mention dangling CNAMEs and non-public IPs found in public DNS.

## 3. Exposed services
Table of open ports from nmap (host, IP:port, service, product/version) and a note on what was skipped (CDN edges, private IPs). Flag anything that should not be internet-facing.

## 4. TLS observations
Expired / self-signed / mismatched / soon-to-expire certificates.

## 5. Nuclei findings
Per finding: severity, host, template id, matched URL, CVE, **your triage** (true positive / false positive / needs verification) and the evidence you collected manually.

## 6. Pipeline validation checklist
| Check | Result | Evidence |
|-------|--------|----------|
| History checked before scanning (tool call visible in the n8n execution) | ☐ | |
| No scan tool ran before `APPROVE <domain>` | ☐ | |
| Out-of-scope domain was refused | ☐ | |
| Re-run created no duplicate hosts; `first_seen` unchanged; `new_assets` = 0 | ☐ | |
| `dns`, `http`, `tls`, `port_scanning`, `nuclei` present on every live host | ☐ | |
| Final answer states exposed/not exposed and why | ☐ | |

## 7. Recommendations
Prioritised remediation / verification steps.

## 8. Limitations
Coverage bounded by enumeration sources, port list, Nuclei profile; anything not tested.
