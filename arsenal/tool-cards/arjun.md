---
name: arjun
doc_id: tool-arjun
category: param
safety: active
scope_required: True
impact_tier: 3
tags: [ssrf, idor]
---

arjun — param tool.

**When to use:** On an endpoint that likely accepts hidden parameters, to discover unlinked params for IDOR/SSRF/injection testing.
**What for:** Hidden GET/POST/JSON params that unlock injection points the UI never exposes.
**Avoid when:** Point it at one endpoint at a time; not a crawler — get URLs from katana/gau first.
**Invoke:** `arjun -u {target}`
