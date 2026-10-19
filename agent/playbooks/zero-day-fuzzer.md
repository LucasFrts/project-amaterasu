---
tool: zero-day-fuzzer
vuln_classes: []   # last-resort generic tool, not class-specific — see WHEN
mcp: null   # HUMAN-RUN ONLY — not exposed via MCP, cannot be self-dispatched
tier: 3
profiles: [normal]
---
## WHEN
Every known-pattern scanner for the surface you're looking at (nuclei templates,
dalfox/xsstrike, sqlmap, the relevant per-class playbook tools) came up clean and you
still suspect something's there — not a first move for ANY specific vuln class. Not
wired into `agent/tool_playbook.py`'s `VULN_CLASS_TOOLS` (it's class-agnostic by
design, so forcing it under one class would surface it in the wrong contexts); this
file exists purely so an operator reading the arsenal catalog finds it documented
instead of silently absent.

## INVOKE
**HUMAN-RUN ONLY.** No MCP exposure — high-volume/malformed-payload fuzzing against a
live target is DoS-adjacent by nature, which the autonomous hunt loop never does on its
own. `python3 -m amaterasu.arsenal.runner run zero-day-fuzzer --target <endpoint-url>
--confirm --egress proxy`. The operator should rate-limit/time-box the run and watch
the target's health during it — this tool's own `avoid_when` calls it "noisy and
exploratory" with a "high false-positive rate."

## READ
Reports anomalies — unexpected errors, reflections, or state changes — against known-
pattern-scanner baseline. Expect noise; most hits need manual triage.

## CONFIRM
No automatic confirmation bar here (unlike the other playbooks) — anomalies are leads,
not findings. Each hit needs the SAME confirm discipline as any other vuln class (the
7-Question Gate) before being treated as a candidate, not just "the fuzzer found
something weird."

## PITFALLS
- High false-positive rate — budget real triage time, don't report raw fuzzer output.
- Service-impact risk on a live target — time-box it and monitor target health.

## SOURCES
- Catalog: `arsenal/tools.yaml` (`zero-day-fuzzer` entry — "noisy and exploratory ...
  high false-positive rate").
- Contract: `agent/mcp/arsenal_mcp_server.py` (deliberately absent from `EXPOSED`).
