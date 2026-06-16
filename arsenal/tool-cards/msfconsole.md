---
name: msfconsole
doc_id: tool-msfconsole
category: exploit
safety: exploit
scope_required: True
impact_tier: 0
tags: [ssrf]
---

msfconsole — exploit tool.

**When to use:** Only after a specific CVE/service is confirmed and you need a working PoC exploit to demonstrate impact.
**What for:** A reproducible exploit (shell/SSRF/auth-bypass) proving the vuln is real and weaponizable for the report.
**Avoid when:** Never on scope alone (requires --confirm); exploit modules can crash services and run code — last resort, with explicit authorization.
**Invoke:** `msfconsole -q -x {resource}`
