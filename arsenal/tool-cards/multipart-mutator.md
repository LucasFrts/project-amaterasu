---
name: multipart-mutator
doc_id: tool-multipart-mutator
category: upload
safety: active
scope_required: True
impact_tier: 2
tags: [rce, xss]
---

multipart-mutator — upload tool.

**When to use:** On a multipart/form-data upload endpoint to mutate boundaries, filenames, and content-types past parser/filter quirks.
**What for:** An upload-filter bypass (polyglot, double-extension, content-type confusion) leading to stored XSS or RCE.
**Avoid when:** Needs a multipart upload endpoint; writes files server-side — confirm scope and remove test artifacts.
**Invoke:** `python3 /workspace/claude-bug-bounty/tools/multipart_mutator.py {target}`
