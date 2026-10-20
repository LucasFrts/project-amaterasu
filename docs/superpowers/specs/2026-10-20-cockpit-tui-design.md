# amaterasu Cockpit TUI — Design

**Date:** 2026-10-20
**Status:** Draft for review
**Author:** Lucas Freitas (w/ Claude)

## Intent & Why

When a hunt runs today, the operator watches `events.jsonl` scroll past or
opens the web dashboard (React, port 8000/5173). Neither answers the
operator's actual question in the heat of a run: *"What is the agent doing
to the target right now, and should I step in?"*

The operator wants a single interactive terminal screen that:

1. Shows, live and animated, **what the agent is doing to the service under
   test** — recon/arsenal tool traffic (command + output) and, surfaced in
   plain language, the agent's current move.
2. Gives a readable **"thinking" summary** — a running natural-language line
   ("now: fuzzing `/api/v2/user` for IDOR, conf 0.6; next: replay w/ victim
   token") derived from `reasoning` events, *without* dumping raw target
   internals, so the operator gets the agent's head at a glance.
3. Is a **cockpit, not a dashboard**: the operator can **pause** the agent
   and **give direction** (seed a host, a vuln-class, a hint) from the same
   screen.
4. Stays **friendly on the surface** (phase flow, status, one summary line)
   while **detail is one keypress away** (full tool output, findings,
   cost, host table) — switchable views, not a wall of data.

This is an *impact-first operator cockpit*: keep the pentester informed
enough to act, without making them parse JSONL.

## Goals

- **G1.** Live, animated terminal view of an in-progress (or finished) run,
  attaching to `targets/<apex>/events.jsonl` by tailing it — no agent-core
  changes required for the baseline.
- **G2.** A persistent header/"flow" strip showing the pipeline phases
  (`recon → fingerprint → triage → cve_analyst → hunt → auth_hunt →
  strix_exploit → validate → report`) with the current phase animated, plus
  current host and run health (idle/running/crashed/done/token-exhausted,
  computed by `telemetry.compute_health`).
- **G3.** A plain-language **"thinking" line** continuously updated from the
  latest `reasoning` event (summary / confidence / next_action) + current
  phase + current `tool_run`.
- **G4.** A **live activity feed** of agent↔target interaction built from
  `tool_run` events (tool, target, command, exit, duration), with the full
  `evidence/tool_N.txt` output openable on demand (detail pane).
- **G5.** **Switchable views** (keyboard-driven) over the same live data:
  at minimum — *Activity* (feed), *Thinking* (reasoning timeline),
  *Findings/Evidence*, *Hosts* (per-host status table), *Cost* (cost_report
  summary). A menu/tab bar lets the operator pick.
- **G6.** **Cockpit controls:** Pause/Resume (flip `copilot-control.json`
  holder operator↔agent) and Direct (append a directive to
  `directives.jsonl`: seed_host / vuln_class / hint). Reuse the exact files
  the web dashboard already uses, so web + TUI stay in sync.
- **G7.** Animation: the current-phase indicator, a live spinner while the
  agent is active, and smooth feed updates — enough motion that the operator
  can tell at a glance it is alive and working.
- **G8.** Launchable standalone: `python3 -m amaterasu.agent.tui <apex>`
  (attaches to the newest run for that apex). Degrades gracefully if the run
  has not started / has finished (shows last known state, no crash).

## Non-Goals

- **NG1.** No new web UI; this is terminal-only. The React dashboard stays.
- **NG2.** Baseline does **not** capture the raw HTTP request→response of
  probes the LLM agent itself fires. That is Phase 2 (see below) and is
  explicitly out of scope for the first build.
- **NG3.** No mid-request hard interrupt. Pause takes effect at the next
  phase/tool boundary (the agent checks the control lock there). Clean stop,
  no corrupted state. (Operator's accepted behavior.)
- **NG4.** The TUI does not run the hunt or spawn the orchestrator; it
  attaches to a run. (An optional convenience flag on the orchestrator to
  spawn the TUI in parallel is a stretch item, below — not core.)
- **NG5.** No LLM calls from the TUI. It is deterministic rendering + file
  reads/appends only (respects the repo's "deterministic code wherever
  possible" philosophy).

## Anti-Goals (would make this a failure even if it "works")

- **AG1.** Becoming a second source of truth. It must read/write the *same*
  files as the dashboard and agent; never a parallel state store.
- **AG2.** Leaking out-of-scope or secret data. It renders already-scrubbed
  events (`telemetry` scrubs secrets before write); it must not re-derive or
  fetch anything the event log scrubbed. Directives it sends are
  scope-gated by the agent on drain (fail-closed) — the TUI does not
  bypass that gate.
- **AG3.** A firehose. If the surface layer is as unreadable as raw JSONL,
  it has failed. Friendly-by-default, detail-on-demand.

## Phasing

### Phase 1 — Cockpit over existing events (THIS build)

Everything in Goals above, driven by files that exist today:
`events.jsonl`, `state.json`, per-host `state.json`, `directives.jsonl`,
`copilot-control.json`, and `evidence/tool_N.txt`. Reuse
`telemetry.parse_events`, `telemetry.compute_health` / `host_health` /
`host_phase`, `graph.build_graph`, `cost_report.analyze_run`, `directives`,
`copilot_control`.

**One scoped agent-core change is required** (revises the earlier
"no core changes" aim — see R3): the autonomous orchestrator loop does
**not** currently read `copilot-control.json` (only `copilot.py`'s drive
loop does), so flipping the holder would be a silent no-op and Pause — the
headline cockpit feature the operator explicitly asked for — would not
work. Phase 1 therefore adds a **minimal, deterministic pause-gate** in the
orchestrator phase loop.

**Gate semantics (must not freeze headless runs).** `copilot-control.json`
is fail-safe *for the copilot*: absent/unknown ⇒ holder `operator`, so
`agent_holds()` is `False` by default. The autonomous orchestrator must do
the opposite by default — run freely when no operator is present. So the
gate does **not** key on "holder == operator" (that is the default state and
would freeze every headless run). Instead it keys on an **explicit pause**:
a new helper `copilot_control.operator_paused(apex_dir) -> bool` returns
`True` **only when the control file exists AND its holder is `operator`**.
No file ⇒ not paused ⇒ run (headless-safe). The operator presses Pause → TUI
calls `set_holder(operator)` (writes the file) → gate sees paused → blocks.
Resume → `set_holder(agent)` → gate proceeds. At each phase/hunt boundary the
loop polls `operator_paused`; while paused it sleeps in a bounded loop and
emits a `paused` telemetry event once on entry and a `resumed` event on exit,
then continues. No LLM, no new state store beyond the one-line helper. This
is the only change outside the new `agent/tui/` package; `provider.py` and
`dispatch.py` are untouched. `copilot.py`'s existing `agent_holds` use is
unchanged.

### Phase 2 — Raw probe interaction feed (DOCUMENTED, DEFERRED)

Surface the actual HTTP request→response of each probe the LLM agent fires.
**Constraint recorded so it is not a trap later:** the default provider is
DeepSeek (API calls), *not* `claude -p`, and the repo also integrates other
LLMs (ollama hybrid, etc.). Therefore Phase-2 capture **cannot** rely on
parsing the `claude -p` stream-json tool-use events — that only exists on
the `--provider claude-code` path. The provider-agnostic tap is the
**proxy/Burp layer** (all probe traffic already routes through the
egress/proxy mesh), emitted as new events (e.g. `probe_http` with
`req_ref`/`resp_ref` pointing at body files, same pattern as the flow
recorder). Phase 1's Activity view is built so a `probe_http` event type
drops into the same feed with no redesign. Phase 2 is **not** built now;
this section exists to keep the Phase-1 data model forward-compatible.

## Users / Context

Single operator (the pentester), running one apex at a time, in a terminal,
during or just after a hunt. Technical, lives in the shell. Wants signal
density tunable: calm overview by default, deep detail on keypress.

## Prior Art in-repo (build ON this, do not duplicate)

- `agent/telemetry.py` — `EventLog`, `parse_events`, `compute_health`,
  `host_health`, `host_phase`. Event envelope: `id, parent, ts, host,
  phase, type, detail`. Append-only JSONL, flushed per line → safe to tail.
- `agent/graph.py` — `build_graph(events, apex)` → nodes/edges (reuse for a
  future Map view; not required for Phase 1 core).
- `agent/cost_report.py` — `analyze_run(events)` → cost/tool/loop summary.
- `agent/directives.py` — append-only steering queue (`seed_host,
  vuln_class, hint, source_node`, pending/consumed).
- `agent/copilot_control.py` — control-lock file, holder ∈ {operator,
  agent}, fail-safe to operator.
- `dashboard/backend/reader.py` — reference for reading state.json + events
  (the TUI mirrors its read logic; it does **not** depend on the FastAPI
  server being up).
- `agent/config.py` — `TARGETS_DIR`, `PHASES`.

## The How — decisions made (my calls, flagged)

- **D1. Framework: Textual** (by Textualize, builds on Rich). Chosen for:
  async event loop (can tail a file + repaint without blocking), real
  widgets (tabs, tables, scrollable log), keyboard bindings, CSS-like
  layout, and built-in animation/transitions for G7. Adds one dependency
  (`textual`) to `requirements.txt`; `rich` comes with it. *Alternative
  considered:* `rich.Live` alone — simpler, but no real interactivity
  (tabs, focus, input) → rejected for a cockpit. *My call.*
- **D2. Placement: a new `agent/tui/` package** (`__init__.py`, `app.py`,
  `datasource.py`, `views/`, `controls.py`), entry point
  `agent/tui/__main__.py` so `python3 -m amaterasu.agent.tui <apex>` works.
  Keeps it beside the other agent modules, import-rooted as
  `amaterasu.agent.tui`. *My call.*
- **D3. Data source = a tailing reader** (`datasource.py`): opens
  `events.jsonl`, seeks by `st_size`, reads only newline-terminated lines
  (same trick as the dashboard WebSocket, `main.py:123-135`), emits parsed
  events to the app on a timer (~250–500ms poll; fast enough to feel live,
  cheap). Also loads `state.json` / per-host state for the Hosts view.
  Pure, injectable (so it can be fed a fixture list in tests). *My call.*
- **D4. Controls write the same files as the dashboard.** Pause/Resume →
  `copilot_control` holder flip (operator↔agent); the orchestrator pause-gate
  (Phase 1 change above) is what makes it actually halt an autonomous run.
  Direct → `directives.append_directive(...)`. **`seed_host` is mandatory**
  on every directive: `directives.append_directive` hard-raises without it
  (`directives.py:42`), and — more importantly — a directive with no host
  cannot be scope-gated on drain, which would violate AG2. The Direct form
  therefore requires a host; a hostless "global hint" is out of scope for
  Phase 1. `vuln_class` and `hint` are optional riders. No new control
  protocol. *My call.*
- **D5. "Thinking" line composed from several live signals**, not a single
  event type. `reasoning` events are emitted only when a candidate is
  produced (`orchestrator.py:2103`), so they are too sparse to carry the
  line alone. The composer takes the most recent of: `reasoning`
  (`summary`/`confidence`/`next_action`), `tool_run` (`tool`/`target`),
  `consult`, `hypothesis`, `pivot`, `host_abandoned`, plus the current
  `phase`/`host`, and renders a one-line "now: … (next: …)" string. Falls
  back to the phase name when nothing richer is live. Deterministic string
  assembly, no LLM. Richer per-step narration (new agent-core emits) is an
  explicit non-goal for Phase 1 — noted as a future enhancement. *My call.*
- **D6. Views (Phase 1): Activity, Thinking, Findings, Hosts, Cost.**
  Tab/number-key switching. Activity is the default. A Map (graph) view is
  a stretch item, not required. *My call.*
- **D7. Attach semantics:** `<apex>` arg resolves `TARGETS_DIR/<apex>`. If
  multiple sub-targets, show the apex-level `events.jsonl`. If the dir is
  absent → friendly "no run found for <apex>" and exit non-zero. If present
  but empty/finished → render last state, keep tailing (so a later run
  appears). **"Current run" is well-defined via `session_start`:**
  `events.jsonl` is append-only and spans successive runs, but
  `orchestrator` emits a `session_start` event at the top of every run
  (`orchestrator.py:1191`). The datasource finds the byte offset of the
  **last `session_start`** and renders the current run from there by default;
  a key (e.g. `h`) toggles full-history view. This needs no new event field.
  *My call.*

## What's left to the builder

- Exact Textual widget tree, CSS, colour theme (respect terminal
  light/dark; the repo has no house TUI theme yet — builder picks a clean,
  legible default).
- Spinner/animation style and tick rate (within G7's "obviously alive"
  bar).
- Keybindings map (e.g. `1..5` views, `p` pause, `d` direct, `q` quit,
  `enter` open detail) — pick sensible, show them in a footer.
- The precise plain-language templates for the thinking line per event
  type (D5 gives the inputs).
- Test seams: `datasource` must accept an injected event iterator / fake
  clock so view-rendering and control-writing are unit-testable without a
  live run (mirror the repo's `--mock`/injectable-deps philosophy). At
  least: tailing-reader parses a growing file correctly; thinking-line
  composer maps sample events to expected strings; pause writes the control
  file; direct appends a well-formed directive; health/phase strip reflects
  sample events.
- `requirements.txt` add (`textual`), and a short `agent/tui/README.md` +
  a mention in the repo `CLAUDE.md` Commands block.

## Stretch (explicitly optional, only if cheap)

- **S1.** `--cockpit` flag on `orchestrator.main` that spawns the TUI
  attached to the run it just started (parallel process). If non-trivial,
  skip — standalone attach (G8) is the real requirement.
- **S2.** A Map view reusing `graph.build_graph` (ASCII/tree rendering of
  host → reasoning → tool_run → finding).

## Open design risks

- **R1.** Textual over SSH / in minimal terminals: ensure it degrades (no
  crash on a dumb terminal). Builder validates `TERM` handling; document a
  `--plain` fallback if trivial, else note the requirement (a non-animated
  Rich.Live fallback) as future work — not a Phase-1 blocker unless easy.
- **R2.** Event volume: a long run's `events.jsonl` can be large. The
  tailing reader must not re-read from byte 0 each tick (seek by size) and
  the Activity feed must cap retained rows (ring buffer) to bound memory.
- **R3.** The pause-gate is the one change inside the agent core. It must be
  surgical: it blocks only at a boundary (never mid-request, per NG3), only
  when `operator_paused` is `True` (control file present *and* holder
  `operator`), via a bounded poll, emitting `paused`/`resumed` telemetry so
  the state is visible in the event log too. It must not change behavior for
  any existing run that never touches the control file (no file ⇒ never
  pauses). Covered by a test asserting a run with no control file never
  blocks, and one asserting an explicit pause then resume unblocks.
