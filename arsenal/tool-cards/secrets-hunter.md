---
name: secrets-hunter
doc_id: tool-secrets-hunter
category: secrets
safety: passive
scope_required: True
impact_tier: 2
tags: []
---

secrets-hunter — secrets tool.

**When to use:** On a target's JS/configs/repos to hunt leaked API keys, tokens, and credentials (wraps trufflehog/gitleaks-style detection).
**What for:** Live leaked secrets (cloud keys, tokens) — often directly exploitable, high-impact findings.
**Avoid when:** Verify each hit is live and in-scope — secret scanners are noisy with false positives and expired keys.
**Invoke:** `bash /workspace/claude-bug-bounty/tools/secrets_hunter.sh {target}`
