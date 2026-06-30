# amaterasu observability map — design

**Date:** 2026-06-29
**Status:** Approved (design); pending implementation plan
**Scope:** Full loop — A (capture) + B (graph) + C (node-web UI) + D (steering)

## Problem

The hunt agent's decisions are opaque after the fact. The existing `dashboard/`
shows a flat timeline and per-host status, but:

1. **Per-host status is fake.** Every domain renders `init`. Root cause:
   `agent/blackboard.py` defines `Apex.set_phase()` but `Subdomain` never writes a
   `phase` key, so `dashboard/backend/reader.py:65`
   (`host_state.get("phase", "init")`) always falls to the default.
2. **Agent reasoning is never recorded.** `run_agent` returns `{raw, data}`; only the
   structured candidate (`vuln_class`, `confirmed`) is logged. The *why* is discarded.
3. **Tool executions are not events.** `runner_fn` runs httpx/sqlmap/etc., but the
   invocation and result never reach the timeline.
4. **No graph structure.** Events are a flat append-only log with no node/edge model
   and no causal links, so the flow can't be seen as a connected map.
5. **No way to steer.** A human reading the dashboard can't direct the agent down a
   chosen path.

Goal: an Obsidian-style node-web that shows what the agent thought, what it did, why,
which tools ran with what result, and how each step caused the next — and lets a human
steer the next move from the map.

## Decisions (locked during brainstorming)

| Fork | Decision |
|---|---|
| MVP boundary | Full loop A+B+C+D. D (steering) sequenced last (highest risk). |
| Graph storage | **Derived from enriched events.** `events.jsonl` stays the single source of truth; each event gains a stable `id` + optional `parent`. Backend builds the graph deterministically. No second artifact, no DB. |
| Steering mechanism | **Async directive queue.** UI writes `targets/<apex>/directives.jsonl`; orchestrator consumes at phase boundaries. Fits the resumable CLI phase machine; works even when the run is in a container. |
| Frontend | **React Flow + force/dagre layout.** Best DX for rich custom node cards (reasoning text, tool output, Steer button); dagre default, d3-force toggle for the organic web. |

These respect the repo philosophy: *files are the source of truth, deterministic code
wherever possible, no DB, external deps injectable so `--mock`/tests stay honest.*

## Architecture

```
agent (instrumented)                      dashboard
─────────────────────                     ─────────────────────────────
runner_fn ─wrap─▶ tool_run event          GET /targets/{apex}/graph
LLM agents ─────▶ reasoning event   ┐        └─ reader → agent/graph.build_graph(events)
consult ────────▶ consult event     ├─▶ events.jsonl ─(mtime memo)─▶ nodes[]+edges[]
orchestrator ───▶ phase_change/...  ┘     │                                │
                                          │                          React Flow "Map" tab
POST /targets/{apex}/directives ──▶ directives.jsonl                  custom node cards
                                          │                          dagre⇄force, side panel
orchestrator (phase boundary) ◀── reads ──┘  ──▶ directive_consumed event ──▶ back on map
```

Single source of truth = `events.jsonl`. The graph is a pure function of it. The
directive queue is the only write path *into* the agent, and it is scope-gated and
budget-bounded like every other agent action.

## §1 — Telemetry capture + status-bug fix (layer A)

### 1a. Fix per-host status (the "all init" bug)

Derive per-host phase and status from host-tagged events, not from the never-written
`host_state["phase"]`:

- `compute_health` gains a way to filter to one host (reuse the same deterministic
  logic, scoped to events where `host == h`).
- Per-host phase = the `phase` of the latest host-tagged `phase_change`/event for that
  host (fallback `idle`/`init` only when the host has truly no events).
- `reader.get_target` stops reading `host_state["phase"]` for the rendered phase/status
  and uses the event-derived values instead.

This removes the fictional default and keeps host status on the same deterministic
source as apex status.

### 1b. Enrich every event

In `agent/telemetry.py`, `EventLog.emit` adds two fields to each record:

- `id` — monotonic `e{n}` per apex (stable across reads; assigned at append time).
- `parent` — id of the causing event (optional; `None` for roots).

Existing fields (`ts, host, phase, type, detail`) are unchanged → backward compatible
with current readers and tests. The append-only, tail-able contract is preserved.

`emit` returns the assigned `id` so callers can thread `parent` into the next event.

### 1c. New event types

| type | detail payload | emitted from |
|---|---|---|
| `reasoning` | `{summary, confidence, next_action}` | hunt / validate / triage / consult — agents return a `rationale` field (JSON schema add). Fallback when absent: truncated `raw`. |
| `tool_run` | `{tool, args, egress, target, exit, duration_ms, summary, result_ref}` | a single central wrapper around `runner_fn`. |
| `consult` | `{reason, advice_summary, leads}` | `_run_consult`. |
| `directive_consumed` | `{directive_id, seed_host, vuln_class}` | orchestrator, when a steering directive is applied. |

`tool_run` full output is written to `evidence/` and referenced by `result_ref` (a path);
the event itself carries only a short `summary` to keep the log small.

Capture must never block the hunt: the `rationale` field is optional and falls back to
truncated raw; telemetry write failures already log-and-continue.

## §2 — Graph derivation + API (layer B)

New pure module `agent/graph.py`:

```python
def build_graph(events: list[dict]) -> dict:  # {"nodes": [...], "edges": [...]}
```

Deterministic, no I/O, unit-testable (events fixture → expected nodes/edges).

- **Nodes**
  - Structural (synthetic, stable ids): `target` (`target:<apex>`), `host`
    (`host:<h>`), `phase` (`phase:<h>:<name>`).
  - Per-event: `reasoning`, `tool_run`, `consult`, `candidate`, `finding`, `cve`.
    Node id = event `id`.
- **Edges**
  - causal: `parent` → child.
  - containment: `target → host → host's events`.
  - reference: `finding → cve`, `candidate → confirmed finding`.
- Each node carries a `data` blob (type-specific) the frontend renders.

### API

`GET /targets/{apex}/graph` → `{nodes, edges}`. Memoized by `events.jsonl` mtime so a
wide-scope graph isn't rebuilt on every poll. Malformed/partial last line tolerated
(same pattern already in `reader.get_events`).

## §3 — Frontend node-web (layer C)

New **"Map"** tab in `dashboard/frontend/src/screens/TargetDetail.jsx`, alongside
Hosts / Timeline / Findings. React Flow canvas.

- **Custom node components per type** — color + icon + rich card. `reasoning` shows the
  why-summary; `tool_run` shows tool + exit + collapsed output; `finding` shows
  vuln_class + severity; `host` nodes are cluster anchors (Obsidian feel).
- **Layout toggle:** dagre top-down (phase-ordered causal DAG, default) ⇄ d3-force
  (organic web). One button.
- **Click node → side panel** with full detail: full tool output (fetched via
  `result_ref`), full reasoning, evidence link, CVE link.
- **Live updates:** reuse the existing WS event stream; each new event patches the graph
  incrementally (add node + edge) — no full reload.
- **Status fix in UI:** `HostsTable` + `StatusPill` render the real per-host
  status/phase from the corrected backend (no more fake `init`).
- **Readability at scale:** filter chips (by type / host / phase) and the React Flow
  minimap.

## §4 — Steering (layer D)

- **`POST /targets/{apex}/directives`** appends `targets/<apex>/directives.jsonl`:
  `{id, ts, seed_host, vuln_class?, hint, source_node, status: "pending"}`.
- **Steer button** on `host` / `candidate` / `reasoning` nodes opens a small form
  (seed host prefilled, optional `vuln_class`, free-text `hint`) → POSTs.
- **Orchestrator consumption:** at phase boundaries (triage / hunt start), read pending
  directives, **scope-gate them** (out-of-scope `seed_host` rejected, fail-closed),
  convert to seeded hunt items / triage signals for that host, mark consumed, emit
  `directive_consumed`. Bounded by the existing hunt/consult budgets so it can't blow
  cost.
- The loop closes visually: a `directive_consumed` event and the reasoning/tool/finding
  events it spawns hang off the directive's source node on the map.

## §5 — Sequencing + testing

### Build order (each a shippable slice)

1. **Status-bug fix + event `id`/`parent`.** Smallest, immediate win.
2. **Reasoning + tool_run + consult capture.** Central `runner_fn` wrap + agent
   `rationale` field.
3. **`agent/graph.py` + `/graph` API.**
4. **React Flow Map tab + UI status fix.**
5. **Directive queue + orchestrator consumption + Steer UI.**

### Testing

- `agent/graph.py` — pure unit tests (events fixture → expected nodes/edges).
- `agent/telemetry.py` — new event shapes + `id`/`parent` threading; write-failure
  continues.
- `dashboard/backend` — per-host status derivation, `/graph` endpoint, malformed-line
  tolerance.
- Orchestrator — directive consumption with `FakeProvider` + an injected directive
  (deterministic, `--mock`-friendly); out-of-scope directive rejected by the gate.
- Frontend — node-component render tests + one graph-build/patch test.

## Risks & mitigations

1. **Wide-scope graphs → too many nodes.** Filters + dagre default + mtime memoization;
   force layout is opt-in.
2. **`rationale` depends on agent JSON compliance.** Fallback = truncated raw so capture
   never blocks the hunt.
3. **Directive queue is a write path into the agent.** Same fail-closed scope gate and
   budget bounds as every other agent action; out-of-scope `seed_host` rejected.
4. **`tool_run` could bloat the log.** Full output goes to `evidence/`; the event keeps
   only a summary + `result_ref`.

## §6 — Cost + loop-waste observability (added 2026-06-29)

Motivated by a live snapchat run: ~$1.5 spent, ~7 findings, no real advance. Analysis
of `events.jsonl` (2368 events) found: a hunt↔analyst phase flip 92× (mostly the
*normal* per-worklist-item `analyst→hunt` structure, accelerated to 2-3s intervals
during rate-limit windows when the LLM returns empty instantly), ~25 opus senior
consults including an exact duplicate (`map.snapchat.com/blocked/ssrf` twice), and —
the root gap — **zero token/cost telemetry**. Spend could not be attributed to any
phase/host/call.

### 6A. `llm_call` cost telemetry (the missing primitive)

Every LLM call emits an `llm_call` event so spend is attributable per phase/host/model.
- `ClaudeCodeProvider`: the data is already parsed and discarded — `claude -p
  --output-format json` returns `total_cost_usd`, `usage.{input,output}_tokens`, and
  `num_turns` in `obj` (provider.py:75). Emit them.
- DeepSeek provider (the default): `agent_loop.run_loop` currently returns only the
  text; sum each turn's `usage` and have the provider emit `llm_call` after the loop.
- detail: `{model, phase, host, input_tokens, output_tokens, cost_usd, num_turns}`.
  phase/host come from the `event_log` position (same source heartbeats use).
- `num_turns` is also the per-call thrash signal (a 40-turn hunt that finds nothing).

### 6B. Loop / no-progress guard (detect + hard cap)

A naive phase-pair counter would misfire — `analyst→hunt` per worklist item is normal.
The real waste signal is **non-productive spin**: the worklist loop running iterations
that return empty/error (rate-limited) or yield no new candidate. Deterministic guard in
the orchestrator worklist:
- Track consecutive no-progress iterations per session (LLM result empty/error, or no
  new candidate added).
- When it exceeds a cap, emit `loop_detected` (detail: `{reason, consecutive, phase,
  host}`) and **break the worklist** — stop spending, move on. Bounded, deterministic,
  never LLM judgment (consistent with the safety-layer philosophy).
- On the map, `loop_detected` renders as a flagged node so a human sees where a run
  stalled.

### 6C. Consult cache hit/miss flag

The senior `consult` event (§1c) gains a `cache_hit` boolean and the duplicate-suppression
key, so a leaking situation-cache (the `map/ssrf` double-consult) is visible on the map
and in tests. Folds into the §1c consult event.

### 6D. `tool_call` telemetry (which tools the agent actually uses)

§1c's `tool_run` captures the *deterministic* recon/fingerprint tools that flow through
`runner_fn`. But the hunt agent's real, mid-hunt tool use happens inside the DeepSeek
`ToolExecutor` (`agent/deepseek/tools.py`) — shell/curl, MCP (burp/rag/hackerone),
browser. Those are invisible today. Emit a `tool_call` event from `ToolExecutor.execute`
(`detail={tool, ok, duration_ms, result_len, args_summary}`, phase/host from the
event-log position). This is the flow-efficiency signal: which tools fire, how often, how
long, and whether the agent is even reaching for the right tooling (under-connected
tools = the "agent feels limited" symptom).

### 6E. Durable consult dedup

The consult advice cache (`ConsultLedger._cache`) is per-run in-memory. The snapchat
double-consult (`map.snapchat.com/ssrf` at 03:51 and 03:58) was across **session
restarts** — each process reset the cache and re-spent the (expensive) opus consult.
Fix: persist the cache per apex (`targets/<apex>/consult-cache.json`) so a resumed/
restarted run reuses prior advice; emit `cache_hit` on the consult event so the leak is
visible. (Supersedes the §6C fold — the consult event + `cache_hit` + durable cache land
together.)

### §7 — Cost/flow analysis bridge + the deferred refinement effort

The telemetry above (`llm_call`, `tool_call`, `loop_detected`, `phase_change`) is the
*instrument*. The bridge task turns it into a ranked optimization backlog:
`agent/cost_report.py` (pure) computes cost-by-phase, cost-by-host, tool-call frequency,
loop incidents, and phase fan-out from a run's events, exposed via
`python3 -m amaterasu.agent.cost_report <apex>`. Its written output seeds a **separate,
deferred** brainstorm→spec→plan for the actual refinements across all four levers the
user named — **prompt quality, model tiers, workflow/iterations, tool wiring** — done
*after* telemetry lands so each change is measured against real cost deltas, not guessed.
Already-evident quick-wins it will surface (e.g. `--tier all` on a 380-host program;
under-used MCP tools) are recorded in the backlog, not coded blind here.

### Sequencing note

6A + 6B run immediately after Slice 1 (stop active token burn, make spend attributable).
6D (tool_call), 6E (consult dedup), and §7 (analysis bridge) follow in Slice 7. The
four-lever refinement work is explicitly deferred to its own data-driven spec.

## Out of scope (explicit)

- Live pause/inject/resume into a running process (rejected in favor of the async
  directive queue).
- Any database or second graph artifact (graph stays derived).
- Auth on the dashboard (remains local-only, no-auth, as today).
