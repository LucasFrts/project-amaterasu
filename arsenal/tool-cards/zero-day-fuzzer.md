---
name: zero-day-fuzzer
doc_id: tool-zero-day-fuzzer
category: fuzz
safety: active
scope_required: True
impact_tier: 2
tags: []
---

zero-day-fuzzer — fuzz tool.

**When to use:** On an endpoint when known-pattern scanners came up empty, to fuzz for novel/anomalous behavior and crashes.
**What for:** Anomalies that hint at undiscovered bugs (errors, reflections, state changes) — leads beyond template coverage.
**Avoid when:** Noisy and exploratory — confirm scope, watch for service impact, and triage hits manually (high false-positive rate).
**Invoke:** `python3 /workspace/claude-bug-bounty/tools/zero_day_fuzzer.py {target}`
