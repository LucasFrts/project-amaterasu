---
name: gau
doc_id: tool-gau
category: crawl
safety: passive
scope_required: True
impact_tier: 3
tags: []
---

gau — crawl tool.

**When to use:** To pull historical URLs for a domain from Wayback/CommonCrawl/OTX without touching the live target.
**What for:** Old/forgotten endpoints, params, and files (legacy APIs, debug pages) that current crawling won't reveal.
**Avoid when:** Output is historical and noisy — many URLs are dead; validate liveness with httpx before hunting them.
**Invoke:** `gau {target}`
