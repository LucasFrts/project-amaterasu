---
name: dnsx
doc_id: tool-dnsx
category: probe
safety: passive
scope_required: True
impact_tier: 3
tags: []
---

dnsx — probe tool.

**When to use:** To resolve a subdomain list to live A/AAAA/CNAME records and drop dead names before probing.
**What for:** Resolved hosts + CNAME chains — feeds takeover checks (dangling CNAMEs) and trims noise from httpx.
**Avoid when:** Not for content/vuln discovery; it only does DNS resolution and record lookups.
**Invoke:** `dnsx -d {target} -silent`
