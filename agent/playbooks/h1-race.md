---
tool: h1-race
vuln_classes: [race-condition]
mcp: null   # HUMAN-RUN ONLY — not exposed via MCP, cannot be self-dispatched
tier: 2
profiles: [normal]
---
## WHEN
A state-changing endpoint (coupon/voucher redeem, balance transfer, vote, limited-stock
purchase) is suspected of a race/TOCTOU flaw. **Prefer amaterasu's own built-in race
primitive first** — `agent/replay.py`'s `burst()`/`cross_burst()` (bounded concurrent
replay through the existing scope-gated `send_fn` seam, already used by `auth_hunt.py`'s
other authz-replay checks) — before reaching for this external tool; it's in-process,
already scope/egress-gated the same way every other deterministic check is, and doesn't
need a separate human-confirm step for a read-only burst (no state-changing burst should
run without one regardless). h1-race is a fallback for cases `burst()`/`cross_burst()`
don't cover (its own request sequencing/timing model), not the first move.

## INVOKE
**HUMAN-RUN ONLY.** No MCP exposure — firing concurrent requests at a state-changing
endpoint can cause a real, possibly irreversible state change (an actual double-spend,
not a simulated one), which is squarely the "no writes/deletes/spam/DoS" ROE line.
`python3 -m amaterasu.arsenal.runner run h1-race --target <endpoint-url> --confirm
--egress proxy`. The operator must confirm the account/data involved is test-owned and
that the state change is recoverable before running it — state that explicitly in your
hunt output as the handoff, don't just name the tool.

## READ
Reports how many of N concurrent requests succeeded against an endpoint expected to
allow only one (or a bounded few) success — e.g. 5/5 coupon redemptions succeeding where
business logic expects 1.

## CONFIRM
Confirmed race = more successes than the business rule allows, reproduced at least
twice (a one-off extra success can be server jitter, not a real TOCTOU window). State
the business impact concretely (double-spend amount, stock oversold count).

## PITFALLS
- Never run against production balances/inventory/coupons you can't restore — insist on
  a test account or a program that explicitly permits this class.
- A single successful race on a LOW-value action (e.g., double-liking a post) is a low
  severity finding even if technically confirmed — scale the report to actual business
  impact, not just "race condition exists."

## SOURCES
- Built-in alternative: `agent/replay.py` (`burst`, `cross_burst`, `_race_verdict`) —
  currently unwired into `auth_hunt.py`/`orchestrator.py` (dead code, flagged
  2026-10-18 for a follow-up wiring task — see project memory).
- Catalog: `arsenal/tools.yaml` (`h1-race` entry).
- Contract: `agent/mcp/arsenal_mcp_server.py` (deliberately absent from `EXPOSED`).
