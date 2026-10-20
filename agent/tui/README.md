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

## What it shows

- **Header / phase strip** — `config.PHASES`, with the current phase
  (most recent event carrying a `phase`) bracketed, and a spinner that
  animates only while `telemetry.compute_health_from(...)` reports
  `"running"` — the one thing on screen that's always obviously alive.
- **Thinking banner** — one line from `thinking.compose_thinking`, redrawn
  every ~300ms as new events are drained from `EventSource.poll()` into a
  bounded in-memory ring buffer (2000 events) so a long run can't grow the
  process without bound. The ring only feeds the Activity/Thinking feeds;
  **Health, Hosts and Cost are computed over the whole `events.jsonl` file**
  (`telemetry.parse_events`), not the capped ring, so `h` (full-history) and
  long runs stay accurate for those views regardless of the ring cap.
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

## Keybindings

| Key | Action |
|---|---|
| `1`-`5` | switch view (Activity / Thinking / Findings / Hosts / Cost) |
| `enter` | (Activity view) open the highlighted row's evidence file |
| `p` | pause the run (`controls.pause`) |
| `r` | resume the run (`controls.resume`) |
| `d` | open/close the direct form (`seed_host` required, `vuln_class` + `hint` optional) — submits on `enter` in the hint field via `controls.send_direction`; an empty `seed_host` raises `ValueError`, which the cockpit catches and shows in the error banner instead of crashing |
| `h` | toggle full-history (`EventSource.reset_full` + re-poll from byte 0) |
| `q` | quit |

## Phase 2 (deferred)

Raw probe HTTP request/response inspection (viewing the actual wire traffic
behind a `tool_run`, not just the evidence-file summary) is out of scope for
this slice — tracked as a follow-up, not built here.
