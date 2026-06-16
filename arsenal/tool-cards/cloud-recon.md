---
name: cloud-recon
doc_id: tool-cloud-recon
category: cloud
safety: passive
scope_required: True
impact_tier: 2
tags: []
---

cloud-recon — cloud tool.

**When to use:** To map a target's cloud footprint (buckets, blobs, functions, metadata exposure) in one orchestrated pass.
**What for:** A picture of the org's exposed cloud assets — candidates for s3scanner and misconfig review.
**Avoid when:** Discovery-oriented; validate exposure on each asset separately before claiming impact.
**Invoke:** `bash /workspace/claude-bug-bounty/tools/cloud_recon.sh {target}`
