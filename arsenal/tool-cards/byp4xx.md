---
name: byp4xx
doc_id: tool-byp4xx
category: bypass
safety: active
scope_required: True
impact_tier: 2
tags: []
---

byp4xx — bypass tool.

**When to use:** On a 401/403/WAF-blocked URL to try header, path, method, and casing tricks that bypass the access control.
**What for:** Access to a protected endpoint (admin/internal) the server thought was locked — proof of broken access control.
**Avoid when:** Only useful against an actually-restricted URL; not a discovery tool — find the 403 first via ffuf/katana.
**Invoke:** `byp4xx {target}`
