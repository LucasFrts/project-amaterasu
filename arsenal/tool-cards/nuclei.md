---
name: nuclei
doc_id: tool-nuclei
category: vuln-scan
safety: passive
scope_required: True
impact_tier: 2
tags: []
---

nuclei — vuln-scan tool.

**When to use:** After recon, on a live in-scope host/URL list, to flag known CVEs, default creds, and misconfigs at critical/high severity.
**What for:** Fast confirmation of known-pattern bugs (exposed panels, CVEs, takeovers) — quick wins before manual hunting.
**Avoid when:** Not for novel or business-logic bugs — templates only catch known patterns; tune severity to avoid info-level noise.
**Invoke:** `nuclei -u {target} -severity critical,high -silent`
