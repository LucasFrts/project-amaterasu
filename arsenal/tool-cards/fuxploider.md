---
name: fuxploider
doc_id: tool-fuxploider
category: upload
safety: active
scope_required: True
impact_tier: 2
tags: [rce]
---

fuxploider — upload tool.

**When to use:** On a file-upload endpoint to probe extension/content-type filters for unrestricted upload leading to RCE.
**What for:** A bypass that lands an executable/webshell — critical-severity unrestricted file upload.
**Avoid when:** Needs a real upload form URL; it writes test files server-side, so confirm scope and clean up artifacts.
**Invoke:** `fuxploider -u {target}`
