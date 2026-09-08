# Business-Logic Hunting Program — Umbrella Spec

Date: 2026-09-07
Status: in progress (S0 MERGED to main 2026-09-08; S1 designed; S2–S3 scoped, not yet designed)
Sub-specs: S0 `2026-09-07-s0-host-budget-allocation-design.md` (merged) · S1 `2026-09-08-s1-flow-capture-engine-design.md` · S2/S3 TBD
Supersedes: `2026-07-13-copilot-flow-recorder-design.md` (approved, never planned —
its operator-driven recorder is absorbed into S1 as the takeover path)

This is the tracking document for a four-part program. Each sub-project gets its own
design spec, implementation plan and merge. This file records **why** the program
exists, **what each part owes the next**, and **which decisions are already locked**,
so the thread survives across sessions.

## Goal

amaterasu today hunts one endpoint at a time and finds clear-cut vulnerability
classes. Business-logic flaws do not live in an endpoint — they live in a multi-step
stateful sequence (cart → coupon → checkout, payout, refund, privilege change), and
they are found by exercising the flow, not by fuzzing a parameter. The program adds
that capability end to end: reach the right host, drive the real flow, mutate it
deterministically, and describe the result in the language a triager and a business
owner both accept.

## The four sub-projects

| | Deliverable | Depends on | Status |
|---|---|---|---|
| **S0** | Host budget allocation + reachability probe. Budget reaches the product hosts at all. | — | **merged** (main, 2026-09-08) |
| **S1** | Flow capture engine: our Chrome (egress proxy, WebRTC off) + browser-use as the hands + ordered CDP capture → `flow.json`; operator takeover; per-flow step and cost caps; per-flow-type instructions. CLI only — dashboard UX deferred to S1b. | S0 | **designed** |
| **S2** | `auth_hunt` evolved (js_api_miner/matrix surface, raised caps, feature exercise) + new `logic_hunt` phase: deterministic mutation catalog over a recorded flow, driven through `replay.py`. | S1 | scoped |
| **S3** | Business-logic report: 5 pillars + CWE-840/OWASP comparative table, and a validation gate for the logic class. | S2 | scoped |

Order is a dependency chain, not a preference. S2 has nothing to mutate without S1's
recorded flow; S1's flows are worthless on a host S0 never funds; S3 describes what
S2 finds.

## Evidence that motivated each part

All four are grounded in the 2026-09-02 privy.io run
(`targets/privy.io/events.jsonl`, 1097 events) plus code read on 2026-09-07.

**S0 — budget never reached the product.** 755 of 873 hunt events went to
home.privy.io (marketing) while dashboard.privy.io (188 surface items) got 3 and
auth.privy.io (311 surface items, the largest surface in the run) got 0. Four root
causes, detailed in the S0 spec: budget drain without per-host quota
(`orchestrator.py:1707`), host ordering blind to surface size (`:1389`, `:2016`),
`unreachable_streak` deliberately telemetry-only (`:1850-1864`), and anon-nav surface
discovery running after allocation (`:1403`).

**S1 — no flow capture exists.** browser-use is already in the repo but only as a
fire-and-forget shell wrapper (`tooling/browser-use/run.sh`) used by the `explore`
role: no `BrowserBackend`, no traffic capture, no session injection, and **no egress
proxy** — the same real-IP leak class already fixed for the chrome MCP. The co-pilot's
`observe_once` dedups by endpoint key and drops order and values, so it produces a
surface, not a flow.

**S2 — `auth_hunt` tests almost nothing.** Its authenticated surface comes only from
the link crawl (`CRAWL_MAX_PAGES_PER_HOST=10`, depth 3) plus replay cases; it never
uses the `js_api_miner` catalog (365 endpoints on stripchat) or the full
`endpoint_matrix`. `MAX_REPLAY_INSTANCES=40` per host, `AUTH_HUNT_PER_CONTEXT=4`. The
sweep does authz-diff and a race burst — it never exercises a feature. On privy the
whole phase ran for 25 seconds.

**S3 — the classes exist but are starved and unreportable.** `business-logic` and
`race-condition` are emitted as leads (`endpoint_matrix.py:143-149`), but
race-condition is structurally dropped by `MATRIX_CLASSES_PER_ENDPOINT` on dense money
endpoints (the code says so in a comment), and neither class appears in
`HIGH_VALUE_CLASSES`, `IMPACT_CLASSES` or `PROOF_REQUIRED`. There is no report shape
for a logical flaw.

## Locked decisions

Recorded so later sessions do not relitigate them.

1. **No Playwright.** The operator ruled it out in favor of browser-use.
2. **Approach C for S1 — sidecar plus CDP attach.** amaterasu launches Chrome
   (`--proxy-server` to the haproxy egress on 8888, WebRTC off,
   `--no-performance-crux`, `--remote-debugging-port`); browser-use runs in its own
   venv and connects to that same Chrome as the hands; `flow_recorder` listens on CDP
   as the ears. Rejected: a subprocess wrapper (cannot record a flow — kills S2) and
   in-process import (async, heavy deps, pollutes the venv and breaks honest `--mock`).
3. **Hybrid acquisition.** browser-use attempts the flow autonomously; when it stalls
   (captcha, payment wall, bot wall) the operator takes over the *same* Chrome window
   and finishes it. Recording is continuous across both modes. This absorbs the
   2026-07-13 operator-driven recorder spec.
4. **Per-flow caps are mandatory.** browser-use spends an LLM call per step, so every
   flow carries a step cap and a cost cap; a flow that exceeds either stops and keeps
   what it recorded.
5. **`logic_hunt` is a new phase AND `auth_hunt` is fixed.** Not either/or — the
   operator was explicit that `auth_hunt` is inadequate on its own terms.
6. **Mutations are deterministic code, verdicts are LLM.** The mutation catalog (skip
   a step, replay a step, negative/zero value, parallel burst, swap owner, downgrade
   price) runs through `replay.py`. An LLM is used only to state the *expected
   invariant* and to judge whether it was violated. Repo philosophy: deterministic
   code wherever judgment is not genuinely required.
7. **Destructive mutations need per-attack human confirm** (carried over from the
   2026-07-13 spec): read/idempotent probes auto-run under the scope and egress
   guards; anything moving money or state is proposed and gated.
8. **The three deterministic safety layers are untouched** by every sub-project:
   pre-dispatch scope gate, ROE prefix, post-PoC scope audit.

## S3 report shape (locked, from the operator's brief)

A business-logic report is written in five pillars, impact first, code last:

1. **Executive summary** — financial, operational or reputational impact in the
   company's language. Not "the endpoint accepts negative integers", but "checkout
   manipulation allows acquiring products without paying".
2. **Intended business flow** — how the rule is supposed to work. A logical flaw is
   meaningless without the business context stated first.
3. **The broken assumption** — precisely what the developers failed to anticipate
   ("the application assumes requests arrive sequentially").
4. **Step-by-step PoC** — reproducible, with the intercepted requests.
5. **Comparative table** — Title (the forbidden action that became possible) ·
   CWE-840 / OWASP Insecure Design · False premise · Technical impact · Remediation.

S3 implements this as the report template plus a validation gate that requires the
flow context (pillars 2 and 3) to be present before a logic-class finding is promoted.

## Program-level follow-ups

Real defects observed alongside this work, tracked here so they are not lost:

- `impact_validation skipped:"no_transport"` on the privy run — the validation phase
  got no send transport. Fold into S2.
- `provider_hybrid reason:"exception"` dozens of times (ollama failing over to
  deepseek). Provider layer, independent of this program.
- `tooling/browser-use/run.sh` sends no proxy — real-IP leak whenever the `explore`
  role runs. S1 fixes it by owning the Chrome; until S1 lands, treat `explore` as
  leaking.
- After S1, `host_value` (S0) should weigh recorded flows: a host with a recorded
  business-logic flow is worth more than its raw surface count implies.
