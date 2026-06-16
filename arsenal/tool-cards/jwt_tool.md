---
name: jwt_tool
doc_id: tool-jwt_tool
category: jwt
safety: active
scope_required: True
impact_tier: 2
tags: [auth-bypass, priv-esc]
---

jwt_tool — jwt tool.

**When to use:** When you've captured a JWT from the app, to test alg-confusion, none-alg, weak-secret, and claim-tampering attacks.
**What for:** A forged/accepted token = authentication bypass or privilege escalation — critical auth finding.
**Avoid when:** Pass the actual token string, not a URL; cracking a strong secret is futile — focus on alg/claim flaws.
**Invoke:** `jwt_tool {target}`
