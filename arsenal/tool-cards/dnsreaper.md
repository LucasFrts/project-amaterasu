---
name: dnsreaper
doc_id: tool-dnsreaper
category: takeover
safety: passive
scope_required: True
impact_tier: 2
tags: []
---

dnsreaper — takeover tool.

**When to use:** On a subdomain with a dangling CNAME/record to test whether it's claimable for subdomain takeover.
**What for:** A confirmed takeover-vulnerable host (100+ signatures) — claim it to prove control, clean high-impact finding.
**Avoid when:** Run per-subdomain after dnsx flags dangling records; don't blind-fire across a full list without resolved CNAMEs.
**Invoke:** `dnsreaper single --target {target}`
