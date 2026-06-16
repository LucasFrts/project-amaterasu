---
name: cloud_enum
doc_id: tool-cloud_enum
category: cloud
safety: passive
scope_required: True
impact_tier: 2
tags: []
---

cloud_enum — cloud tool.

**When to use:** Early in cloud recon, with the org/brand keyword, to enumerate public AWS/Azure/GCP assets (buckets, blobs, apps).
**What for:** A list of the org's exposed cloud storage and services — candidates to feed into s3scanner and manual review.
**Avoid when:** Keyword-driven and best-effort; results need validation and it only finds publicly enumerable resources.
**Invoke:** `cloud_enum -k {target}`
