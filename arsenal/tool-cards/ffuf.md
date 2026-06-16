---
name: ffuf
doc_id: tool-ffuf
category: fuzz
safety: active
scope_required: True
impact_tier: 2
tags: []
---

ffuf — fuzz tool.

**When to use:** On a live host to brute-force hidden directories/files (admin, backups, .git, API roots) when crawling found little.
**What for:** Unlinked content — admin panels, exposed configs, backup archives — that becomes the foothold for a finding.
**Avoid when:** Active and high-volume — confirm scope and add rate limiting on fragile/WAF'd targets; tune the wordlist to the tech stack.
**Invoke:** `ffuf -u {target}/FUZZ -w /usr/share/seclists/Discovery/Web-Content/common.txt -mc 200,301,302,401,403`
