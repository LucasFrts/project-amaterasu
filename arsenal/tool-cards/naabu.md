---
name: naabu
doc_id: tool-naabu
category: probe
safety: active
scope_required: True
impact_tier: 3
tags: []
---

naabu — probe tool.

**When to use:** On a confirmed in-scope host to find open TCP ports beyond 80/443 (admin panels, dev services, databases).
**What for:** Open ports that expose non-web services or forgotten apps — surface that recon-by-domain misses.
**Avoid when:** Active port scanning is noisy — confirm the host is in scope first; don't blanket-scan whole ranges.
**Invoke:** `naabu -host {target} -silent`
