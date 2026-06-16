---
name: s3scanner
doc_id: tool-s3scanner
category: cloud
safety: passive
scope_required: True
impact_tier: 2
tags: []
---

s3scanner — cloud tool.

**When to use:** When you've guessed/harvested an S3 bucket name (from JS, DNS, or app refs) and want to test its ACL exposure.
**What for:** Open/listable/writable buckets — data exposure or supply-chain write access, often high impact.
**Avoid when:** Needs a bucket name, not a domain — derive candidates from cloud_enum/JS mining first.
**Invoke:** `s3scanner -bucket {target}`
