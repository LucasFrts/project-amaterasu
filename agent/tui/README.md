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
python3 -m amaterasu.agent.tui <apex>   # attach directly to one target
python3 -m amaterasu.agent.tui          # no apex: opens the Home screen
```

With an apex, it attaches directly, spawning the orchestrator first if it
isn't already running -- this spawn has NO confirm card and no keypress, a
deliberate exception to the confirm-before-spawn rule below for this one-arg
form (see `__main__.py`'s module docstring). If `targets/<apex>/` doesn't
exist yet, it prints a friendly `no run found for <apex>` and exits
non-zero instead of opening an empty screen. If the fail-closed preflight
refuses the spawn (most often: no `program.txt`, which lives in the
operator's `--scope` dir and is never written into `targets/<apex>/`) but
the target dir already holds a prior run (`state.json`/`events.jsonl`), it
attaches read-only to that run instead of refusing -- a target with
neither a live run nor any run history is the only hard refusal.

## Home screen (Task 5, `agent/tui/home/`)

With no apex, `__main__.py` opens `home.screen.HomeApp` instead of attaching
blind — the cockpit's analyst-first entry point, replacing the old bare
`picker.TargetPickerApp` grid-and-nothing-else. It scans `config.TARGETS_DIR`
and, per target, composes a short derived brief (`home.brief`) instead of
handing over a table to decode: status, phase, and what the state on disk
actually says happened.

**What it shows:** one row per target (apex, phase, a liveness badge, a
spinner frame while actually live — `motion.spinner_frame`, never drawn on a
stalled/inactive row) plus the selected row's derived brief text underneath.
A target scaffolded for a hunt but never run yet (`program.txt`/
`00-scope.md` present, no `state.json`) is listed too (`picker.scan_never_run`)
so the first hunt on a freshly scoped program has a row to select.

**Keys:** `↑↓` navigate · `↵` attach to the selected target, read-only, if
it's already running OR has run before (a real `state.json`/`events.jsonl`
on disk — `picker.has_run_history`), else open a "start a hunt" confirm
card for it (a never-run target always takes this second branch) · `n`
open a confirm card for a fresh hunt on the selected target regardless of
its history · `p` open a card to pick a subset of `config.PHASES` to run ·
`t` open a card to run one arsenal tool · `r` rescan · `q`/`escape` close an
open card (one layer), or quit with none open. On an open `n`/`p` (hunt or
phases) card, `c` toggles `--crawl` (deep authenticated endpoint harvest —
the single highest-impact flag `launch._extra_opts` validates; it is the
only one of that allowlist reachable from Home today).

**Needs-confirm tools get a SECOND gesture:** on an open `t` (tool) card,
`--confirm` is NOT in the argv the card shows for a `requires_confirmation`
row until the operator presses `c` to arm it — a plain `enter` on an
unarmed row refuses, naming the missing `c`. Cycling to a different row
(`↑↓`) disarms again, so switching from a passive tool to an exploit one
always re-requires the explicit gesture. This closes the gap where
`t` → `↓`×n → `enter` could fire `msfconsole --confirm` on one
unsupervised keypress.

**Confirm-before-spawn rule:** every launch path (`n`/`p`/`t`, and `↵` on a
not-yet-running target) opens a card built by `home.launch`'s fail-closed
preflight (`LaunchPlan`) that renders the *exact* argv before anything can
run. `home.launch.is_launchable(plan)` must hold AND the operator must
press `enter` on that open card — one keypress alone never starts traffic;
`escape` closes the card without spawning anything. On confirm, `HomeApp`
calls the `spawn_fn` it was constructed with (so a real launch gets the
correct cwd/import root) and exits with `launched` set to that plan;
`__main__.main` then attaches the cockpit for that apex without spawning the
same argv a second time. See `home/screen.py`'s module docstring and
`home/launch.py` for the preflight itself.

`picker.py` now holds only the pure `scan_all`/`scan_targets`/
`scan_never_run`/`has_run_history`/`tool_log_path`/`launch_argv_for`/
`is_sandbox_apex` helpers Home's scan and launch cards consume — no app
class, no Textual import; the interactive shell lives in `home/screen.py`.
(`format_row`/`_mode_cell`/`_subdomain_cell` were the retired grid's
per-column formatters; Home renders the whole list as one multi-line
string via `screen.render_list_text`, which never called them, so they
were deleted rather than kept unwired — a SANDBOX apex's marker now comes
from `render_list_text` itself, not a styled table cell.)

**Tool evidence (Finding 8):** a confirmed `t` (tool) launch's detached
child has its stdout/stderr redirected into
`targets/<apex>/evidence/tool-<name>-<timestamp>.log` (`picker.tool_log_path`
derives the path from the same argv the confirm card showed); `main`
prints that path alongside the argv so the run is re-readable later instead
of existing only on whatever terminal happened to be open when it wrote.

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

**`Aggregator.save_snapshot()` wiring (I7, fixed):** it raises `RuntimeError`
if called after any `apply()` — it is only valid immediately after a fresh
`cold_fold`. This used to mean the cockpit's poll loop never called it
anywhere, so `load_snapshot()` always returned `None` and every attach paid
the full cold fold the snapshot exists to avoid. Now wired at the two call
sites that genuinely are "a cold_fold with no apply() since": right after
the mount-time `cold_fold` (`_load_initial_state`) and right after `h`'s own
re-fold (`action_toggle_history`). Both calls are best-effort (a write
failure only costs a slower NEXT attach, never the current one). Mid-run
snapshotting (during the poll loop's incremental `apply()` calls) is still
not supported — a future resumable-snapshot feature there would need
`Aggregator` to track enough state to re-key itself after incremental
`apply()` calls, which it deliberately does not do today (see
`aggregate.py`'s own docstring on `save_snapshot`).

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
  - `1` **Activity** — every event in the run (not just `tool_run`), one
    row per event: host, agent, event type, target, result. `enter` on a
    row opens the evidence file the event recorded (`detail.result_ref`,
    resolved under the apex dir) in the Thinking pane.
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
  - `4` **Hosts** — one row per host known to the incrementally-folded
    `RunState` (`aggregate.Aggregator`, discovered from the event
    stream), with phase and a Portuguese liveness label from
    `liveness.compute_status` (never the raw English status token).
  - `5` **Cost** — the same per-event cost logic `cost_report.analyze_run`
    computes (top LLM calls, leads without a verdict, reclaimed budget,
    tool frequency), hand-folded incrementally into `RunState` instead —
    the poll loop never calls `analyze_run` itself (that was 16.9ms of
    every 300ms tick on a real run; see "Shell" above).
  - `6` **Reasoning** (`views/reasoning.py`, Tasks 9-11) — the same agent
    graph shown several ways, `t` cycles between them: a causal **tree**
    (`agent_id` nested under whatever dispatched it, derived by projecting
    `agent/graph.py`'s own `ev["parent"]` causal edges onto agent
    granularity), time-right **swimlanes** (one marker-string row per
    agent over a trailing window, `▶`/`▪`/`⚠`/`◆` for activity, a
    continuous `■═…` span for a stalled agent that keeps growing with
    zero new events — liveness here, like Hosts, is time-derived, so this
    view refreshes every tick regardless of whether new events arrived),
    first-person PT-BR **narrative** (`narrate.py`, zero LLM calls; `f`
    filters it to one agent), and **chat** — read-only Q&A over the run
    (`i` jumps straight into it), answered by a real LLM call
    (`chat.ChatSession`, the same provider/model tier the run itself
    uses unless a test injects a fake one) grounded in the cached events,
    with a cost ledger of its own (see Cost above) and, when the model
    names one, a confirm-gated `pause`/`resume`/`directive` action card
    (`enter` confirms, `esc` cancels) that only ever reaches the run's
    real control files after the operator presses `enter` on that card.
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
  - `7` **Leads** (`views/leads.py`) — one row per dispatched lead
    (host · vuln class · agent · turns used so far / `max_turns`, when
    the dispatch recorded one — otherwise a named gap, never a silent
    blank) and its current verdict state.
  - `8` **Health** (`views/health.py`) — deterministic health sections
    folded from the event stream: stalled hosts/agents (`travados`,
    `compute_status`-driven, so it refreshes every tick on elapsed
    wall-clock time, not only on a new event), degraded tools and
    unreachable leads (`ferramentas`), loop incidents, egress, MCP
    retries/pool drains, and pending `human_needed` items.

Every view's own key — `1` through `8` — is listed in the Keybindings
table below alongside the rest; this list only covers what each one
*shows*, not how to get to it.

## Keybindings

The authoritative list is `app.py`'s `BINDINGS`; this mirrors it. A key
marked "hidden" has no entry in the status-bar hint (`show=False` in
`BINDINGS`) but still works — press `?` for a live list of every binding
that is actually reachable right now (`check_action`-filtered, so a
Reasoning-only key does not show up while, say, Findings is open).

| Key | Action |
|---|---|
| `1`-`8` | switch view: Activity / Thinking (Detalhe) / Findings (Achados) / Hosts / Cost / Reasoning (Raciocínio) / Leads / Health (Saúde) |
| `?` | help overlay — every binding that works right now |
| `enter` | (Activity view) open the highlighted row's evidence file; (Reasoning view, tree/lanes) open the highlighted agent's lead's decision chain, falling back to its raw event if it has no lead; (a chat-proposed action card open) confirm it |
| `n` | (Reasoning view, only while a decision chain is open) open the next lead's chain, wrapping back to the first after the last |
| `t` | (Reasoning view only, hidden) cycle mode: tree → lanes → narrative → chat → tree |
| `i` | (Reasoning view, hidden) jump straight into chat mode and focus the question input |
| `f` | (Reasoning view, narrative mode only, hidden) filter the feed to the selected row's agent; press again to clear |
| `[` / `]` | (Reasoning view, lanes mode only, hidden) pan the swimlane window back / forward. The brief's own vocabulary is `h`/`l`; `h` is already "toggle full-history" below, and Textual can't dispatch two different actions off one key within the same bindings map, so this uses `[`/`]` instead — see `app.py`'s `BINDINGS` comment. |
| `/` | focus the Activity view's own filter input |
| `a` | (hidden) acknowledge the persistent confirmed-finding banner; a no-op when no alert is up |
| `p` | pause the run (`controls.pause`) |
| `r` | resume the run (`controls.resume`) |
| `d` | open/close the direct form (`seed_host` required, `vuln_class` + `hint` optional) — submits on `enter` in the hint field via `controls.send_direction`; an empty `seed_host` raises `ValueError`, which the cockpit catches and shows in the error banner instead of crashing |
| `h` | toggle full-history (`EventSource.reset_full` + re-poll from byte 0) |
| `c` | (hidden) open the credentials modal — only live while Health's own `humano` section has a critical, still-actionable `human_needed` on record and the run has not ended |
| `tab` | (hidden) toggle the roster overlay — only live at the narrow breakpoint (40-60 cols), the one width where the always-visible roster is itself hidden |
| `esc` | close whatever transient layer is topmost (confirm card → credentials modal → direct form → roster overlay → chain/filter), then quit if nothing was open |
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
