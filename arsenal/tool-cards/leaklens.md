---
name: leaklens
doc_id: tool-leaklens
category: js
safety: passive
scope_required: True
impact_tier: 3
tags: []
---

leaklens — js tool.

**When to use:** On a live in-scope web app: crawl its pages + JS bundles and scan for leaked secrets, recovering and rescanning inline source-map sources (catches secrets minified bundles hide).
**What for:** A JSON list of secret matches (rule, value location, validation status) grounded in the live app + its recovered original sources.
**Avoid when:** Not a vuln scanner. Keep --validate and --js-intel-npm-check OFF in scope (they send secrets/third-party traffic). For an endpoint/URL map use katana; for historical URLs use gau.
**Invoke:** `leaklens scan {target} --crawl --js-intel --format json --output :memory: --no-update-check`
