---
name: recon-engine
doc_id: tool-recon-engine
category: recon
safety: passive
scope_required: True
impact_tier: 3
tags: []
---

recon-engine — recon tool.

**When to use:** As the one-shot recon kickoff on a new apex — chains subdomain enum, URL discovery, liveness, and a nuclei pass.
**What for:** A structured recon output directory (subdomains, live URLs, scan hits) — the full picture before manual hunting.
**Avoid when:** Heavier and slower than single tools — use for an initial sweep, not when you already know the one host to hit.
**Invoke:** `bash /workspace/claude-bug-bounty/tools/recon_engine.sh {target}`
