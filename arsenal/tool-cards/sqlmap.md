---
name: sqlmap
doc_id: tool-sqlmap
category: sqli
safety: active
scope_required: True
impact_tier: 2
tags: [sqli]
---

sqlmap — sqli tool.

**When to use:** On a single suspected parameter showing SQL-error or boolean/time anomalies, to confirm and characterize the injection.
**What for:** Proof of SQLi (DBMS, injection type, extractable data) — high-impact, high-payout finding.
**Avoid when:** Don't fire site-wide (noisy, WAF/lockout/DB-load risk); point at one suspected param and keep level/risk modest.
**Invoke:** `sqlmap -u {target} --batch --level 2 --risk 2`
