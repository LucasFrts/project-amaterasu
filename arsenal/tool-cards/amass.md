---
name: amass
doc_id: tool-amass
category: recon
safety: passive
scope_required: True
impact_tier: 3
tags: []
---

amass — recon tool.

**When to use:** After subfinder, to widen subdomain coverage with amass's larger passive source set and ASN/whois pivots.
**What for:** Additional subdomains subfinder missed — better recall on large orgs before probing.
**Avoid when:** Skip active brute mode here (passive only); slower than subfinder, so don't use it as the sole first pass under time pressure.
**Invoke:** `amass enum -passive -d {target}`
