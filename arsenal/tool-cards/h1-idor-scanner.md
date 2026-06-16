---
name: h1-idor-scanner
doc_id: tool-h1-idor-scanner
category: idor
safety: active
scope_required: True
impact_tier: 2
tags: [idor]
---

h1-idor-scanner — idor tool.

**When to use:** On an authenticated endpoint with object identifiers (IDs, UUIDs) to test for IDOR/BOLA across user contexts.
**What for:** Cross-account data access proof — IDOR/BOLA is consistently high-payout and business-critical.
**Avoid when:** Needs valid session(s) and ID-bearing endpoints; active cross-account requests — confirm scope and test accounts.
**Invoke:** `python3 /workspace/claude-bug-bounty/tools/h1_idor_scanner.py {target}`
