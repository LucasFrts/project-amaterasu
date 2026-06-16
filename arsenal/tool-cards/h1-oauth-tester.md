---
name: h1-oauth-tester
doc_id: tool-h1-oauth-tester
category: oauth
safety: active
scope_required: True
impact_tier: 2
tags: [csrf, open-redirect]
---

h1-oauth-tester — oauth tool.

**When to use:** On an OAuth/OIDC login flow to test redirect_uri validation, state/CSRF, and token leakage.
**What for:** Account-takeover-grade OAuth flaws (open redirect_uri, stolen code/token) — critical auth impact.
**Avoid when:** Needs a real OAuth flow to drive; not applicable to apps without federated/OAuth login.
**Invoke:** `python3 /workspace/claude-bug-bounty/tools/h1_oauth_tester.py {target}`
