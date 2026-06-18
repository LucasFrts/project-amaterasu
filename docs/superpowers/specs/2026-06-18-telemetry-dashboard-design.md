# Telemetry + live dashboard for hunt runs

## Problem

The orchestrator runs as a CLI process with no live visibility into what it's
doing. Today, understanding a run requires reading `state.json` after the
fact (a 512KB file for a wide-scope target like snapchat.com) — there is no
timestamped record of *when* a phase changed, *why* the agent made a given
call (consult opus, accept/reject a candidate, validate pass/fail), or
*whether* a run ended cleanly, crashed, or hit a token/usage limit mid-flight.
When a run is killed (SIGKILL, OOM, VPN drop, hitting Claude usage limits),
nothing distinguishes that from a normal idle state — the next session has
to infer it by eyeballing `state.json` mtimes and guessing.

We need:
1. A structured, timestamped event log of what the orchestrator does and
   decides, per target.
2. Deterministic crash / token-exhaustion detection (not LLM judgment).
3. A modern, dark-mode-by-default web dashboard to visualize, per target:
   current status, last run, what was accomplished, blockers/crashes,
   agent decisions, detected tech, candidates, and confirmed findings.

This is purely observability — it does not change hunt behavior, scope
enforcement, or model selection.

## Relationship to the in-flight resume-status work

A separate, already-implemented (not yet merged) branch
(`orchestrator-resume-status`) adds `compute_status(apex)` — a pure function
that inspects `state.json` after a run and reports `core_done`, `cap_gaps`,
`internal_pending`, `unvalidated_candidates` — plus a `STATUS: {json}` line
printed at the end of `main()`, a `mark_tested`-ordering fix, and
`find_last_active_apex()`. This spec does **not** duplicate that work: the
dashboard's "what's left to do" panel consumes `compute_status()` once
merged. This spec adds the piece that work doesn't cover — a live,
timestamped event/decision stream and explicit crash/limit detection.

## Data model: `events.jsonl`

One append-only JSONL file per apex: `targets/<apex>/events.jsonl`. Not
per-host — a wide-scope target can have thousands of hosts; one file per
apex with a `host` field per line keeps file count bounded and tailing
simple.

Each line:

```json
{"ts": "2026-06-18T14:32:01Z", "host": "api.target.com", "phase": "hunt",
 "type": "decision", "detail": {"action": "consult_opus", "reason": "blocked", "vuln_class": "ssrf"}}
```

`type` is one of:

- `session_start` — orchestrator process started (`detail`: apex, phases, tier, pid).
- `session_end` — process finishing cleanly. `detail.reason` ∈ `{done, error}`.
  Only written when the process gets to run its own exit path — see crash
  detection below for the case where it can't.
- `phase_change` — every `apex.set_phase()` / `sd.set_phase()` call. `detail`: old/new phase.
- `decision` — consult triggered, candidate accepted/rejected, validate
  pass/fail, triage model picked (sonnet/haiku), cap_gap detected. `detail`
  is decision-specific but always has `action` and `reason`.
- `finding` — a candidate was created or promoted to confirmed. `detail`:
  vuln_class, severity (when known), candidate vs confirmed.
- `limit_hit` — `provider.py`'s existing `_LIMIT_MARKERS` check
  (`session limit`, `usage limit`, `rate limit`) fired. `detail`: which
  marker, which phase/host was running.
- `error` — a caught exception (`run_agent`, fingerprint job, etc).
  `detail`: phase, host, exception type + truncated message (no full
  traceback — keeps the line small and avoids leaking secrets accidentally
  embedded in a traceback).
- `heartbeat` — emitted every 15s by a background thread while the
  orchestrator process is alive. `detail`: current phase, current host (if any).

Events are append-only and never rewritten — unlike `state.json`'s
read-modify-atomic-write pattern, this is a pure write-ahead log. No
rotation/cap in v1 (out of scope, see below).

## Crash / token-exhaustion detection

Deterministic, not inferred by an LLM:

- **Token/usage limit**: `provider.py` already detects `_LIMIT_MARKERS` in
  CLI output. Hook that detection to also emit a `limit_hit` event before
  the existing failure path returns. The dashboard surfaces this target as
  `token-exhausted` (distinct from `crashed`) until a new `session_start`
  for that apex appears.
- **Crash (SIGKILL/OOM/VPN drop/uncaught fatal)**: the orchestrator cannot
  run cleanup code if it's killed outright, so detection lives on the
  *reading* side, not the writing side. Rule: if the last event for an apex
  is `heartbeat` (not `session_end`) and more than 2× the heartbeat interval
  (30s) has elapsed since that heartbeat's `ts`, the dashboard marks that
  apex `crashed`. This requires no new signal from the dying process — only
  a wall-clock check on read.
- **Clean exit**: a top-level `try/finally` in `orchestrator.main()` writes
  `session_end` with `reason=done` or `reason=error` (the existing global
  exception path already exists implicitly via Python's default traceback —
  this spec adds a `finally` block that always gets to write the line first
  for handled exceptions; SIGKILL still falls through to the heartbeat-based
  detection above, which is the only mechanism that needs to be reliable
  against an unclean kill).

## Orchestrator instrumentation

New module `agent/telemetry.py`:

```python
class EventLog:
    def __init__(self, apex_dir: Path): ...
    def emit(self, type: str, *, host: str | None = None,
              phase: str | None = None, detail: dict | None = None) -> None
    def start_heartbeat(self, interval: float = 15.0) -> None   # background thread
    def stop_heartbeat(self) -> None
```

Append-only writes (no atomic-rewrite needed — JSONL is inherently safe to
append from a single writer thread; the heartbeat thread and main thread
share a lock around the file handle to avoid interleaved partial lines).

Call sites in `orchestrator.py` (mirrors the existing `apex.set_phase`
call sites — same places, additive):

- `main()`: `session_start` before `run()`, `session_end` in a `finally`.
- Every `apex.set_phase(...)` / `sd.set_phase(...)`: paired `phase_change` emit.
- `_run_consult`: `decision` event when a consult is triggered (mirrors the
  existing `apex.set_phase("senior")` call site).
- Hunt loop: `decision` event on candidate accept/reject, `finding` event on
  `sd.add_candidate` / `sd.confirm`.
- `validate` phase: `decision` event with pass/fail.
- Fingerprint job's existing `except Exception` branch (`orchestrator.py`
  fingerprint loop): also emit `error`.
- `provider.py`'s `_LIMIT_MARKERS` branch: emit `limit_hit` (provider needs a
  reference to the current apex's `EventLog`, threaded through the same way
  `provider` is already injected — no global state).

This is additive instrumentation only — no existing control flow changes
(separate from, and layered on top of, the resume-safety branch's
`mark_tested`-ordering fix, which this spec does not touch).

## Backend: FastAPI, no database

Reads directly from existing files — `state.json` (snapshot) and the new
`events.jsonl` (timeline). No new persistence layer to maintain.

- `GET /api/targets` — one row per apex dir under `targets/`: name, current
  phase, derived status (`running` / `idle` / `done` / `crashed` /
  `token-exhausted` — computed via the heartbeat-age rule above), last-run
  timestamp (state.json mtime), confirmed count, core-hosts
  fingerprinted/total.
- `GET /api/targets/{apex}` — full `state.json` content plus
  `compute_status()` output (once the resume-status branch merges; until
  then, the cap_gaps/internal_pending fields are simply omitted).
- `GET /api/targets/{apex}/events?since=<ts>&type=<type>` — paginated replay
  of `events.jsonl`, newest first, optional type filter.
- `WS /api/targets/{apex}/stream` — tails `events.jsonl` (poll the file for
  new lines every 1s; no inotify dependency) and pushes new events to
  connected clients as they're appended.

## Frontend: React + Tailwind, dark mode by default

Three screens:

1. **Overview** — a card grid, one per apex: colored status pill (green
   running / gray idle / red crashed / amber token-exhausted / blue done),
   last-run time, confirmed-findings count, a thin progress bar
   (fingerprinted/total core hosts).
2. **Target detail** — tabs:
   - *Hosts*: table of host, tier, tech, phase, top suspected classes,
     candidate/confirmed counts.
   - *Timeline*: live feed of `decision` / `finding` / `error` /
     `limit_hit` events, newest on top, streamed via the WebSocket.
   - *Findings*: candidates and confirmed findings grouped by vuln_class,
     each with its evidence/severity when available.
3. **Alerts** — cross-target view: every `crashed` / `token-exhausted`
   target and every open `cap_gap` (once merged), so the user has one place
   to see what needs attention without opening every target individually.

No auth, no multi-user concerns — this is a local-only tool, bound to
localhost, for the single operator running hunts on this machine.

## Testing

- `agent/tests/test_telemetry.py`: `EventLog.emit` writes a well-formed JSON
  line; concurrent `emit` calls from the heartbeat thread and main thread
  never interleave into a corrupt line (stress test with a lock).
- Orchestrator test: a `run_agent` that raises mid-hunt still results in an
  `error` event being written before the run loop moves to the next item.
- Crash-detection unit test: given an `events.jsonl` whose last line is a
  `heartbeat` older than 2×interval, the status function returns `crashed`;
  given a `session_end` as the last line, returns based on its `reason`.
- Backend: `GET /api/targets` against a fixture `targets/` directory with
  one crashed, one running (recent heartbeat), one done apex — asserts the
  three statuses are computed correctly.
- Frontend: component test that the status pill renders the right color for
  each of the five states; WebSocket reconnect-and-replay test (dropped
  connection, frontend re-fetches `since=<last-seen-ts>` on reconnect so no
  events are lost).

## Out of scope

- No rotation/cap on `events.jsonl` in v1 — same posture as `state.json`
  today (no rotation either); revisit if file size becomes a problem in
  practice.
- No per-host `events.jsonl` — apex-level granularity only, per the
  decision above.
- No authentication/multi-user support — single local operator.
- No historical analytics/trends UI (e.g. "success rate over time") — v1 is
  current-state + live timeline only. A future spec can add aggregate
  analytics once there's enough event history to make it worthwhile.
- No change to hunt behavior, model selection, scope enforcement, or the
  resume-status branch's own changes — this spec is purely additive
  observability that reads the same files plus the new event log.
- No cost/token-count-per-call tracking in v1 (confirmed out of scope by
  user during brainstorm) — `limit_hit` events flag when a limit was *hit*,
  but this spec does not add per-call token accounting.
