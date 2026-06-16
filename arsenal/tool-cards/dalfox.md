---
name: dalfox
doc_id: tool-dalfox
category: xss
safety: active
scope_required: True
impact_tier: 2
tags: [xss]
---

dalfox — xss tool.

**When to use:** On a URL with reflected/queried parameters to verify exploitable XSS with DOM-aware payloads and context analysis.
**What for:** Confirmed reflected/DOM XSS with a working payload — a reportable, demonstrable finding.
**Avoid when:** Feed it real parameterized URLs (from arjun/katana), not bare hosts; active payloads — confirm scope first.
**Invoke:** `dalfox url {target}`
