# S1 — Flow Capture Engine (browser-use + ordered CDP recorder) — Design

Date: 2026-09-08
Status: approved-for-planning
Sub-project: 2 of 4 in the business-logic hunting program (S0 → **S1** → S2 → S3)
Program spec: `2026-09-07-business-logic-hunting-program.md`
Absorbs: `2026-07-13-copilot-flow-recorder-design.md` (its operator-driven recorder
becomes S1's takeover path)
Builds on: `agent/browser.py` (`chrome_launch_argv`, `ab_mcp_argv`), `agent/crawl.py`
(`to_instance`, `_strip_identity_headers`, `_redact_query_creds`), `agent/session.py`,
`agent/scope_gate.py`, `agent/telemetry.py`, `agent/config.py`.

## Problem

amaterasu hunts one endpoint at a time. Business-logic flaws do not live in an
endpoint — they live in a multi-step stateful sequence (cart → coupon → checkout,
payout, refund, privilege change). Nothing today records a full flow as an ordered,
value-carrying, replayable ledger.

The co-pilot's `observe_once` dedups by endpoint key and drops order and values, so it
produces a *surface*, not a *flow*. `crawl.to_instance` strips identity and redacts
credentials correctly, but returns `None` for anything not object-scoped and carries no
sequence — it answers "which endpoints exist", not "what happened, in what order, with
what values".

S2 cannot mutate a flow that was never recorded. S1 records it.

## What already exists (and therefore is NOT built here)

Discovered by code read on 2026-09-08; this materially shrinks S1:

- **Our hardened Chrome already exists.** `agent/browser.py:115` `chrome_launch_argv`
  launches the real Chrome binary with `--proxy-server` pointed at the haproxy egress
  (with the loopback exemption), `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`,
  `--disable-features=WebRtcHideLocalIpsWithMdns`, a persistent per-apex/per-context
  profile, and `--remote-debugging-port`. This is exactly the Chrome the program spec's
  Approach C calls for. S1 reuses it as-is.
- **The sidecar-attaches-to-our-Chrome pattern is already proven.** `ab_mcp_argv(port)`
  attaches agent-browser to that Chrome over `--cdp`. browser-use attaches the same way.
- **Identity stripping and credential redaction already exist** in `crawl.py`
  (`_strip_identity_headers`, `_redact_query_creds`) and are reused verbatim.

So S1's genuinely new work is: the browser-use sidecar wiring, the ordered recorder,
the flow store, the caps, and the per-flow-type instructions.

## Locked decisions

From the program brainstorming (1-4) and the 2026-09-08 session (5-6):

1. **Sidecar + CDP attach.** amaterasu owns the Chrome; browser-use is the hands;
   `flow_recorder` is the ears. Rejected: a subprocess wrapper (cannot record a flow)
   and an in-process import (async, heavy deps, pollutes the venv, breaks honest `--mock`).
2. **Hybrid acquisition.** browser-use drives autonomously; when it stalls (captcha,
   payment wall, bot wall) the operator takes over the *same* Chrome window and finishes
   by hand. Recording is continuous and identical across both modes — the recorder
   listens to CDP and does not know or care who is clicking.
3. **Per-flow caps are mandatory.** browser-use spends an LLM call per step, so every
   flow carries a step cap and a cost cap. Exceeding either stops the flow and KEEPS
   what was recorded — a truncated flow is still a flow.
4. **Destructive actions need explicit human confirm** (carried from the 2026-07-13
   spec) — but S1 only *records*; nothing in S1 replays or mutates. The confirm rail
   lands in S2, where mutation happens.
5. **Engine only, CLI first.** No dashboard UI in S1. Record/label/hunt UX is deferred
   to S1b, after `flow.json`'s shape is proven against a real target. Building UI on an
   unvalidated schema is how the schema gets frozen wrong.
6. **DeepSeek drives browser-use, DOM-only.** Reuses the `DEEPSEEK_API_KEY` already in
   `.env` via the OpenAI-compatible `base_url`, consistent with the rest of the pipeline.
   DeepSeek has no vision, so browser-use runs on the DOM/accessibility tree alone.
   **Accepted cost:** lower completion rate on visually-encoded UI (canvas, captcha,
   layouts without semantics). This is the explicit trade for staying inside the repo's
   existing cost envelope; the operator-takeover path (decision 2) is the mitigation, and
   S1's telemetry must make the stall rate measurable so the choice can be revisited with
   data rather than argued.

## Non-goals

- No replay, no mutation, no attack traffic. S1 records; S2 attacks.
- No dashboard UI (decision 5).
- No new auto-LLM phase in the orchestrator. Flow capture is an operator-invoked CLI
  action, not a phase the hunt pipeline runs on its own.
- No vision model wiring (decision 6). The `flow_model` seam must not preclude it later.
- No Burp traffic source. CDP is the capture path; the existing `TrafficSource` seam
  stays available for a later merge.

## Architecture

```
operator CLI: python3 -m amaterasu.agent.flow record <apex> --name checkout \
                  --task "add an item to the cart and reach the payment step"
        │
        ├─▶ chrome_launch_argv(...)          [EXISTS] real Chrome, egress-proxied,
        │       remote-debugging-port=N       WebRTC off, persistent profile
        │
        ├─▶ browser_use_sidecar(port=N)      [NEW] own venv, DeepSeek via OpenAI-compat
        │       drives the page, step+cost capped        base_url, DOM-only
        │       stalls ─▶ prints the takeover banner, waits for the operator
        │
        └─▶ flow_recorder.capture_ordered()  [NEW] CDP Network events, IN ORDER,
                NO dedup, values kept                 scope-tagged, identity-stripped
                        │
                        ▼
             targets/<apex>/flows/<name>/
               flow.json  steps.jsonl  bodies/
```

The recorder is deliberately independent of the driver: if browser-use fails entirely,
the Chrome and the recorder still stand, and the operator can record the whole flow by
hand. That is decision 2's real payoff — the autonomous path is an accelerator, never a
dependency.

## Components

### `agent/flow_recorder.py` (NEW) — pure core, injected seams

```python
def capture_ordered(backend, *, in_scope_fn, since=None, extra_strip=None) -> list[dict]:
    """Drain the backend's CDP network events IN ORDER, no dedup, values kept.
    Each step: {seq, ts, method, url, headers, body, resp_status, resp_body,
                in_scope, source}.
    Reuses crawl._strip_identity_headers / _redact_query_creds — credentials are
    scrubbed, genuine object ids and bodies are KEPT (they are the flow's substance).
    Out-of-scope requests are TAGGED in_scope=False, never silently dropped: the
    ledger must be complete for the flow to be auditable, and the hunt filters later."""

def label_flow(steps: list[dict]) -> list[dict]:
    """Deterministic step_type per step from method + path shape + is_sensitive:
    read | read-object | state-change | auth | sensitive. Never an LLM."""

def persist_flow(apex_dir, name: str, steps: list[dict], *, meta: dict) -> Path
def load_flow(apex_dir, name: str) -> dict
```

**Body storage differs deliberately from `crawl.persist_instances`.** That function keys
each body file by a hash of `endpoint_key`, so two records on the same endpoint overwrite
one another. In an ordered flow that collision is the *normal* case, not an edge case —
`POST /cart` appears three times with three different bodies. S1 keys body files by
`seq` plus a content hash, so every step's request and response body survives
independently. This is the same collision the 2026-07-13 spec flagged and is the one
place S1 must not reuse the existing helper.

### `agent/browser_use_sidecar.py` (NEW) — the driver seam

```python
def run_task(task: str, *, cdp_port: int, model_cfg: dict, max_steps: int,
             max_cost_usd: float, on_step=None) -> dict:
    """Run one browser-use task against the ALREADY-RUNNING Chrome at cdp_port.
    Returns {"status": "completed"|"stalled"|"cap_reached", "steps": n,
             "cost_usd": x, "why": "..."} — never raises into the caller.
    Subprocess, own venv, DeepSeek via OpenAI-compatible base_url."""
```

Caps are enforced by the sidecar wrapper, not trusted to browser-use's own accounting:
the wrapper counts steps it observes and stops the process at the ceiling. A stalled or
capped run is a normal outcome that hands control to the operator, not an error.

### `agent/flow.py` (NEW) — the CLI

`record` (launch, drive, record, persist), `list`, `show <name>`, `label <name>`
(re-run the deterministic labeler). Operator-set labels are marked and never
auto-overwritten — carried from the 2026-07-13 spec.

### Instructions for browser-use (the "detailed instructions" requirement)

A flow-type instruction library (`agent/flow_prompts.py`, plain data — no LLM):
per-flow-type preambles (checkout, coupon/discount, refund, payout, privilege change,
account settings) that tell browser-use what "done" means for that flow, which steps
matter, and the hard rules — **never complete a real payment, never spend real balance,
stop at the confirmation step**. This is the S1 half of the safety story: the recorder
cannot un-buy something the driver bought.

## Data model

```
targets/<apex>/flows/<name>/
  flow.json     # {name, apex, created, task, driver, model, status,
                #  steps_recorded, cost_usd, caps:{max_steps,max_cost_usd},
                #  steps:[{seq, method, url, step_type, sensitive, in_scope,
                #          label?, operator_set?, body_ref, resp_body_ref}]}
  steps.jsonl   # the ordered ledger, one concrete step per line
  bodies/       # request+response bodies, keyed by seq + content hash
```

`targets/` is already gitignored per-engagement state.

## Safety

- **Scope**: every recorded step is scope-tagged; out-of-scope steps are marked, kept in
  the ledger for auditability, and excluded from anything S2 later hunts.
- **Egress**: the Chrome is the existing egress-proxied, WebRTC-off one. This closes a
  live defect — today's `tooling/browser-use/run.sh` passes NO proxy, so the `explore`
  role leaks the real host IP on every run. S1 removes that path's reason to exist.
- **No attack traffic**: S1 records real user actions only.
- **No destructive completion**: the instruction library forbids completing payments or
  spending balance; caps bound the blast radius of a driver that misbehaves.
- **Redaction**: credentials scrubbed from headers and query strings on every persisted
  step; object ids and bodies kept, because they are what the flow is.

## Telemetry

`flow_record_start` / `flow_record_stop` `{name, driver, steps, cost_usd, status}`,
`flow_driver_stall` `{name, step, why}`, `flow_cap_reached` `{name, cap, value}`.
The stall rate is the measurement that makes decision 6 (DOM-only DeepSeek) revisable
with evidence.

## Testing (TDD, offline)

Every live seam — the CDP backend, the sidecar subprocess, the clock — is injected, so
the whole module is testable with no browser and no network.

- `capture_ordered`: order preserved; NO dedup (the same endpoint three times yields
  three steps); values kept; identity headers stripped; query creds redacted; object ids
  and bodies preserved; out-of-scope tagged, not dropped.
- Body storage: two steps on the same URL with different bodies produce two distinct body
  files — the explicit regression against `crawl.persist_instances`' collision.
- `label_flow`: each step_type; sensitive money/PII steps flagged.
- `persist_flow`/`load_flow`: round-trip, including a truncated (cap-reached) flow.
- Sidecar: step cap stops the run and KEEPS the partial flow; cost cap likewise; a
  stalled driver returns `status="stalled"` rather than raising; a crashed sidecar leaves
  the recorder's ledger intact.
- CLI: `record` persists a flow; `list`/`show` round-trip it; `label` never overwrites an
  `operator_set` label.
- Scope: a flow whose steps touch an out-of-scope host records them tagged and excluded.

Live smoke (record a real flow end to end) is deferred, consistent with SP1–SP4 and S0.

## Slicing (the plan finalizes)

1. `flow_recorder.py` pure core — `capture_ordered`, `label_flow`, `persist_flow`,
   `load_flow`, with the seq-keyed body store. TDD, no integration.
2. `browser_use_sidecar.py` — subprocess wrapper, DeepSeek via OpenAI-compat base_url,
   step + cost caps, stall detection. Injected process seam.
3. `flow_prompts.py` — the per-flow-type instruction library, including the
   never-complete-a-payment rules.
4. `flow.py` CLI — `record` / `list` / `show` / `label`, wiring the existing
   `chrome_launch_argv` to the sidecar and the recorder.
5. Telemetry + the `explore` role's migration off `tooling/browser-use/run.sh` (closing
   the real-IP leak).

## Follow-ups (non-blocking)

- **S1b**: the dashboard record/label/hunt UX, once `flow.json` has proven itself.
- Vision-model support behind the `flow_model` seam, if the stall telemetry justifies the
  cost.
- Burp as a second ordered `TrafficSource` merged into a flow.
- After S1 lands, S0's `host_value` should weigh recorded flows: a host carrying a
  recorded business-logic flow is worth more than its raw surface count implies.
