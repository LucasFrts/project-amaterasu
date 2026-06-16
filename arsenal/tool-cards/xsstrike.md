---
name: xsstrike
doc_id: tool-xsstrike
category: xss
safety: active
scope_required: True
impact_tier: 2
tags: [xss]
---

xsstrike — xss tool.

**When to use:** On a parameterized URL when dalfox is inconclusive — XSStrike does context-aware fuzzing and WAF-aware payload generation.
**What for:** A working XSS payload tuned to the injection context, including filter/WAF evasion — a confirmed reflected/DOM XSS.
**Avoid when:** Slower and chattier than dalfox; use as the second-opinion engine on a specific param, not a bulk scanner.
**Invoke:** `python3 /opt/XSStrike/xsstrike.py -u {target}`
