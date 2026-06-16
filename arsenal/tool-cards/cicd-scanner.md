---
name: cicd-scanner
doc_id: tool-cicd-scanner
category: cicd
safety: passive
scope_required: True
impact_tier: 2
tags: []
---

cicd-scanner — cicd tool.

**When to use:** When the target exposes CI/CD surface (GitHub Actions, pipelines, build configs) to find misconfigs and injection points.
**What for:** CI/CD weaknesses (pipeline injection, leaked workflow secrets, poisoned artifacts) — supply-chain impact.
**Avoid when:** Only relevant when CI/CD assets are in scope and reachable; not applicable to a plain web app surface.
**Invoke:** `bash /workspace/claude-bug-bounty/tools/cicd_scanner.sh {target}`
