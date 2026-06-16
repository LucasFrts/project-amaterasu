---
name: vuln-scanner
doc_id: tool-vuln-scanner
category: vuln-scan
safety: active
scope_required: True
impact_tier: 2
tags: [sqli, xss, ssti]
---

vuln-scanner — vuln-scan tool.

**When to use:** On a live in-scope target to run the bundled XSS/SQLi/SSTI/MFA/SAML probe suite in one pass.
**What for:** A consolidated set of vuln probe results across common classes — broad first-pass coverage.
**Avoid when:** Active probes across multiple classes — confirm scope; for a single class/param, use the dedicated tool (dalfox/sqlmap).
**Invoke:** `bash /workspace/claude-bug-bounty/tools/vuln_scanner.sh {target}`
