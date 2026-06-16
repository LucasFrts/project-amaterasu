---
name: interactsh-client
doc_id: tool-interactsh-client
category: oob
safety: passive
scope_required: False
impact_tier: 2
tags: [rce, ssrf, sqli, xxe]
---

interactsh-client — oob tool.

**When to use:** To get an OOB callback domain for confirming BLIND SSRF/XXE/RCE/SQLi where there's no in-band response.
**What for:** An interaction server + unique payload domain — DNS/HTTP hits prove blind, otherwise-invisible vulns.
**Avoid when:** Takes no target (it issues callback domains) — embed the generated domain in your payload, then watch hits here.
**Invoke:** `interactsh-client`
