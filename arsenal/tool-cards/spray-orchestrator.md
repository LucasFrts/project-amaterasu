---
name: spray-orchestrator
doc_id: tool-spray-orchestrator
category: cred
safety: active
scope_required: True
impact_tier: 2
tags: []
---

spray-orchestrator — cred tool.

**When to use:** Only against an in-scope login with explicit authorization, to run a controlled, lockout-aware password spray.
**What for:** Valid credentials on a known-weak/default-policy login — direct authenticated access.
**Avoid when:** Requires --confirm; high risk of account lockout and ToS violation — never without explicit program permission and throttling.
**Invoke:** `bash /workspace/claude-bug-bounty/tools/spray_orchestrator.sh {target}`
