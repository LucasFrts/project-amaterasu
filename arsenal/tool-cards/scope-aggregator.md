---
name: scope-aggregator
doc_id: tool-scope-aggregator
category: scope
safety: passive
scope_required: True
impact_tier: 3
tags: []
---

scope-aggregator — scope tool.

**When to use:** At program kickoff, to pull and normalize the program's in-scope assets from platform scope sources.
**What for:** A clean canonical in-scope asset list — the boundary every later tool must respect.
**Avoid when:** Run once up front, not per-target; output still needs a human sanity check against the program policy.
**Invoke:** `bash /workspace/claude-bug-bounty/tools/scope_aggregator.sh {target}`
