---
name: h1-race
doc_id: tool-h1-race
category: race
safety: active
scope_required: True
impact_tier: 2
tags: [race-condition]
---

h1-race — race tool.

**When to use:** On a state-changing endpoint (coupon redeem, balance transfer, vote) suspected of race conditions, to fire concurrent requests.
**What for:** Proof of a race/TOCTOU flaw (double-spend, limit bypass) — high business impact.
**Avoid when:** Sends bursts of concurrent requests — confirm scope and avoid irreversible state changes on production data.
**Invoke:** `python3 /workspace/claude-bug-bounty/tools/h1_race.py {target}`
