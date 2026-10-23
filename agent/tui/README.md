# Cockpit TUI

A live, read-mostly Textual cockpit — the single UI for the project (it
supersedes the earlier React/FastAPI web dashboard, retired 2026-10-23) —
that attaches to one hunt run under `targets/<apex>/` and tails its
`events.jsonl` natively, no websocket server required. No new state store — the
operator controls it exposes (`pause`/`resume`/`direct`) write to the same
files `agent/copilot_control.py` and `agent/directives.py` already use, so a
run behaves identically whether it's steered from the cockpit or any other
path into those files.

## Run it

```bash
# from the PARENT of this repo checkout (the import root):
python3 -m amaterasu.agent.tui <apex>
```

If `targets/<apex>/` doesn't exist yet, it prints a friendly
`no run found for <apex>` and exits non-zero instead of opening an empty
screen.

## Shell (Task 7)

`app.py` is a thin shell: compose, the poll worker, bindings, and view
switching. Everything that renders is a widget under `widgets/`:

- `widgets/chrome.py` — the phase strip, spinner, thinking banner and the
  error/alert banners.
- `widgets/roster.py` — the **permanently visible** host/agent roster, with
  liveness computed by `liveness.compute_status`. This is not one of the
  number-key views; it is mounted beside them (`#main-split` in
  `cockpit.tcss`) so a stalled agent is visible without the operator
  pressing anything (spec's G1).
- `widgets/statusbar.py` — the fixed three-zone status line (left: phase/
  health, center: the stalled count or the current thinking line, right:
  key hints). The right zone never truncates; center is the one zone
  allowed to lose content on a narrow terminal.

State comes from `aggregate.Aggregator`: a `cold_fold` once at mount, then
`apply()` on just the newly-tailed events every poll tick. **The poll path
never calls `telemetry.parse_events` or `cost_report.analyze_run`** — that
was measured at 105.8ms of every 300ms tick on a real 8.4MB/18,973-event
log; see the Task 7 report for the before/after numbers. Layout is
responsive via `theme.breakpoint_for` (`<40` tiny / `40-60` narrow /
`60-100` compact / `100-140` full / `>140` wide), applied as a class on the
`Screen` from a ~50ms-debounced resize handler.

**`Aggregator.save_snapshot()` limitation:** it raises `RuntimeError` if
called after any `apply()` — it is only valid immediately after a fresh
`cold_fold`. The cockpit's poll loop therefore never calls it; snapshotting
mid-run is not supported by this module as written. A future resumable-
snapshot feature would need `Aggregator` to track enough state to re-key
itself after incremental `apply()` calls, which it deliberately does not do
today (see `aggregate.py`'s own docstring on `save_snapshot`).

## What it shows

- **Header / phase strip** — `config.PHASES`, with the current phase
  (most recent event carrying a `phase`) bracketed, and a spinner that
  animates only while at least one host or agent reads `active`/`thinking`/
  `starting` per `liveness.compute_status` — the one thing on screen
  that's always obviously alive.
- **Roster** — always visible beside the content views; see "Shell" above.
- **Thinking banner / status bar center** — one line from
  `thinking.compose_thinking` over just the newly-tailed events, redrawn
  every ~300ms as new events are drained from `EventSource.poll()` into a
  bounded in-memory ring buffer (2000 events) so a long run can't grow the
  process without bound. The ring only feeds the Activity/Thinking feeds;
  **Hosts and Cost are read off the incrementally-folded `RunState`**
  (`aggregate.Aggregator`), not a full-file rescan, so `h` (full-history)
  re-folds the whole file once (an explicit, rare, operator-triggered
  reset) and long runs otherwise stay cheap per tick regardless of log size.
- **Views (number keys select; Activity is the default):**
  - `1` **Activity** — the `tool_run` feed (host, tool, target, exit code).
    `enter` on a row opens the evidence file the event recorded
    (`detail.result_ref`, resolved under the apex dir) in the Thinking
    pane.
  - `2` **Thinking** — the `reasoning` timeline (also doubles as the
    evidence viewer above).
  - `3` **Findings** (`views/findings.py`, Task 12) — one row per
    `RunState.findings` entry: vuln class · host · severity · 7-Question
    Gate state. A gate-passed finding and an unreviewed candidate render
    with a visibly different badge style, glyph AND label (never color
    alone) — the one thing this view must never blur. `enter` opens a
    popup over the dimmed list (`widgets/popup.py`) with evidence, PoC
    path and scope-audit result, each stated explicitly ("indisponível")
    when absent rather than left blank; a candidate's popup never prints
    a "questions satisfied" line, since the gate has not run on it yet.
    `esc` closes the popup first (one layer per press), then quits —
    Findings has no further layer beneath the popup, unlike Activity's
    filter.
  - `4` **Hosts** — one row per host (from the apex `state.json`'s
    `subdomains`, or discovered from the event stream if that's absent),
    via `telemetry.host_phase` / `telemetry.host_health`.
  - `5` **Cost** — a summary from `cost_report.analyze_run` (top LLM
    calls, leads without a verdict, reclaimed budget, tool frequency).
  - `6` **Reasoning** (`views/reasoning.py`, Tasks 9-11) — the same agent
    graph shown several ways, `t` cycles between them: a causal **tree**
    (`agent_id` nested under whatever dispatched it, derived by projecting
    `agent/graph.py`'s own `ev["parent"]` causal edges onto agent
    granularity), time-right **swimlanes** (one marker-string row per
    agent over a trailing window, `▶`/`▪`/`⚠`/`◆` for activity, a
    continuous `■═…` span for a stalled agent that keeps growing with
    zero new events — liveness here, like Hosts, is time-derived, so this
    view refreshes every tick regardless of whether new events arrived),
    and first-person PT-BR **narrative** (`narrate.py`, zero LLM calls;
    `f` filters it to one agent). `chat` is still a reserved mode slot for
    a later task (a real LLM chat over the run); selecting it shows an
    explicit "not implemented yet" placeholder, never a crash.
    `[`/`]` pan the swimlane window back/forward. `enter` on a tree/lane
    row opens that agent's **lead's decision chain** (Task 11,
    `chain_for()`) in its own pane (`#chain-view`/`#chain-body` — NOT the
    Thinking pane; a chain used to render into `#thinking-body`, which
    the poll loop's `_append_thinking` overwrites on every `reasoning`
    event, so a live run would silently wipe an open chain out from under
    the operator while the `n` hint stayed up) — six ordered stages
    (`sinal → teoria → aposta → ação → evidência → veredicto`), each
    sourced from real events only; a stage with nothing real behind it is
    named as missing, never invented (and `sinal` has no real telemetry
    to source from at all today — see the module note above `chain_for`
    in `views/reasoning.py` for why and the follow-up it names). While a
    chain is open, `n` opens the next lead's chain, wrapping back to the
    first after the last; every poll tick re-renders the open chain in
    place (so a live lead's chain fills in as its events arrive) and the
    status bar's hint zone only advertises `n` while a chain is actually
    on screen. A row not tied to any lead (a narrative-mode row, or an
    agent that never got far enough to own a `lead_key`) falls back to
    opening its raw event in the Thinking pane instead.

## Keybindings

| Key | Action |
|---|---|
| `1`-`6` | switch view (Activity / Thinking / Findings / Hosts / Cost / Reasoning) |
| `enter` | (Activity view) open the highlighted row's evidence file; (Reasoning view, tree/lanes) open the highlighted agent's lead's decision chain, falling back to its raw event if it has no lead |
| `n` | (Reasoning view, only while a decision chain is open) open the next lead's chain, wrapping back to the first after the last |
| `t` | (Reasoning view only) cycle mode: tree → lanes → narrative → chat → tree |
| `f` | (Reasoning view, narrative mode only) filter the feed to the selected row's agent; press again to clear |
| `[` / `]` | (Reasoning view, lanes mode only) pan the swimlane window back / forward. The brief's own vocabulary is `h`/`l`; `h` is already "toggle full-history" below, and Textual can't dispatch two different actions off one key within the same bindings map, so this uses `[`/`]` instead — see `app.py`'s `BINDINGS` comment. |
| `p` | pause the run (`controls.pause`) |
| `r` | resume the run (`controls.resume`) |
| `d` | open/close the direct form (`seed_host` required, `vuln_class` + `hint` optional) — submits on `enter` in the hint field via `controls.send_direction`; an empty `seed_host` raises `ValueError`, which the cockpit catches and shows in the error banner instead of crashing |
| `h` | toggle full-history (`EventSource.reset_full` + re-poll from byte 0) |
| `q` | quit |

## Pause ("pausa pendente")

`p` (and a chat-confirmed `pause` proposal, Task 17) write the pause
immediately via `controls.pause` -> `copilot_control.set_holder`, but that
file write does not itself stop anything — the orchestrator only ever
CHECKS it at a `copilot_control.pause_wait()` call site, and a hunt wave
between two of those can run for minutes. Until a real `"paused"` event
lands (emitted by `pause_wait`'s own `emit_fn` the instant the orchestrator
actually blocks), the status bar shows `pausa pendente — aguardando fim de
<phase>` rather than claiming "paused" — an honest "not yet", never an
optimistic one.

**Known coverage gap, not a bug:** as of this writing, `orchestrator.py`
only calls `pause_wait()` at the START of the `hunt`, `auth_hunt`, and
`strix_exploit` phases — there is no checkpoint for `recon`, `fingerprint`,
`triage`, `battery`, `cve_analyst`, `validate`, or `report`. A pause
requested while the run is in one of those un-checkpointed phases stays
"pendente" until the run reaches `hunt`/`auth_hunt`/`strix_exploit` — and if
the run finishes (or those phases are skipped via `--phases`) before it
ever reaches one, the pause never takes effect and "pausa pendente" never
clears on its own. This is honest behavior (the indicator never claims an
effect the data doesn't support), but it means a pause can look stuck for a
long time, or forever, on a run whose remaining phases don't include one of
the three checkpointed ones. Confirm the run reached the finished state (or
one of the three checkpointed phases) before assuming a pause has hung.

## Phase 2 (deferred)

Raw probe HTTP request/response inspection (viewing the actual wire traffic
behind a `tool_run`, not just the evidence-file summary) is out of scope for
this slice — tracked as a follow-up, not built here.
