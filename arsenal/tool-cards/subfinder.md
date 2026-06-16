---
name: subfinder
doc_id: tool-subfinder
category: recon
safety: passive
scope_required: True
impact_tier: 3
tags: []
---

subfinder — recon tool.

**When to use:** First step on a new apex domain — passively enumerate subdomains from cert transparency, passive DNS, and OSINT sources.
**What for:** A deduplicated list of live subdomains that expands attack surface and seeds httpx/dnsx probing.
**Avoid when:** Don't run on a single host/URL or an IP — it expects an apex domain; for wide multi-apex scope, batch per apex.
**Invoke:** `subfinder -d {target} -silent`
