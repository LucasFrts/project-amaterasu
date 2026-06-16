---
name: httpx
doc_id: tool-httpx
category: probe
safety: passive
scope_required: True
impact_tier: 3
tags: []
---

httpx — probe tool.

**When to use:** On a subdomain/URL list from recon, to find which hosts are live HTTP(S) and grab title, tech stack, and status code in one pass.
**What for:** A triaged list of live web hosts with tech fingerprints — the entry point for picking what to hunt next.
**Avoid when:** Not a vuln scanner — it only fingerprints; don't expect findings, feed its output to katana/nuclei/ffuf.
**Invoke:** `httpx -u {target} -silent -title -tech-detect -status-code`
