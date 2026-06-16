---
name: katana
doc_id: tool-katana
category: crawl
safety: passive
scope_required: True
impact_tier: 3
tags: []
---

katana — crawl tool.

**When to use:** On a live web host to actively crawl links, forms, and JS-referenced endpoints into a URL map.
**What for:** A live endpoint/parameter map for the app — feeds arjun, ffuf, dalfox, and nuclei.
**Avoid when:** Crawls the live app (sends requests) — for purely historical URLs use gau instead; respect rate limits on fragile targets.
**Invoke:** `katana -u {target} -silent`
