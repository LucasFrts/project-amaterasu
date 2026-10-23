# Cockpit TUI

A live, read-mostly Textual dashboard that attaches to one hunt run under
`targets/<apex>/` and tails its `events.jsonl`. No new state store — the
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
  - `3` **Findings** — the `finding` event feed.
  - `4` **Hosts** — one row per host (from the apex `state.json`'s
    `subdomains`, or discovered from the event stream if that's absent),
    via `telemetry.host_phase` / `telemetry.host_health`.
  - `5` **Cost** — a summary from `cost_report.analyze_run` (top LLM
    calls, leads without a verdict, reclaimed budget, tool frequency).
  - `6` **Reasoning** (`views/reasoning.py`, Task 9) — the same agent
    graph shown two ways, `t` cycles between them: a causal **tree**
    (`agent_id` nested under whatever dispatched it, derived by projecting
    `agent/graph.py`'s own `ev["parent"]` causal edges onto agent
    granularity) and time-right **swimlanes** (one marker-string row per
    agent over a trailing window, `▶`/`▪`/`⚠`/`◆` for activity, a
    continuous `■═…` span for a stalled agent that keeps growing with
    zero new events — liveness here, like Hosts, is time-derived, so this
    view refreshes every tick regardless of whether new events arrived).
    `[`/`]` pan the swimlane window back/forward; `enter` on any node/lane
    opens the raw event behind it in the Thinking pane. `narrative`/`chat`
    are reserved mode slots for later tasks; selecting one shows an
    explicit "not implemented yet" placeholder, never a crash.

## Keybindings

| Key | Action |
|---|---|
| `1`-`6` | switch view (Activity / Thinking / Findings / Hosts / Cost / Reasoning) |
| `enter` | (Activity view) open the highlighted row's evidence file; (Reasoning view) open the highlighted node/lane's raw event |
| `t` | (Reasoning view only) cycle mode: tree → lanes → narrative → chat → tree |
| `[` / `]` | (Reasoning view, lanes mode only) pan the swimlane window back / forward. The brief's own vocabulary is `h`/`l`; `h` is already "toggle full-history" below, and Textual can't dispatch two different actions off one key within the same bindings map, so this uses `[`/`]` instead — see `app.py`'s `BINDINGS` comment. |
| `p` | pause the run (`controls.pause`) |
| `r` | resume the run (`controls.resume`) |
| `d` | open/close the direct form (`seed_host` required, `vuln_class` + `hint` optional) — submits on `enter` in the hint field via `controls.send_direction`; an empty `seed_host` raises `ValueError`, which the cockpit catches and shows in the error banner instead of crashing |
| `h` | toggle full-history (`EventSource.reset_full` + re-poll from byte 0) |
| `q` | quit |

## Phase 2 (deferred)

Raw probe HTTP request/response inspection (viewing the actual wire traffic
behind a `tool_run`, not just the evidence-file summary) is out of scope for
this slice — tracked as a follow-up, not built here.
