---
name: linkfinder
doc_id: tool-linkfinder
category: js
safety: passive
scope_required: True
impact_tier: 3
tags: [idor]
---

linkfinder — js tool.

**When to use:** On a JS file/URL to extract endpoints, API paths, and routes hidden inside front-end bundles.
**What for:** Undocumented API endpoints and internal routes — surface the app never links, prime IDOR/auth targets.
**Avoid when:** Point it at JS files (or a page that loads them), not arbitrary HTML; pairs with gau/katana to find the JS first.
**Invoke:** `linkfinder -i {target} -o cli`
