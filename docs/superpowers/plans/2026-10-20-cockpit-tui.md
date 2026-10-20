# amaterasu Cockpit TUI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An interactive, animated terminal cockpit that shows a live amaterasu hunt (phase flow, agent↔target tool activity, a plain-language "thinking" line) and lets the operator pause the agent and steer it — reading/writing the same files the run and web dashboard already use.

**Architecture:** A new `agent/tui/` package. Pure, injectable logic modules (tailing event reader, thinking-line composer, control wrappers) are unit-tested in isolation; a thin Textual `App` composes them into views with keybindings and animation. One surgical agent-core change: an explicit-pause gate at the orchestrator's hunt boundary, driven by a new `copilot_control` helper, so Pause actually halts an autonomous run without freezing headless runs.

**Tech Stack:** Python 3.10+, Textual (new dep; brings Rich), existing `agent/{telemetry,copilot_control,directives,config,cost_report,graph}.py`. pytest.

**Spec:** `docs/superpowers/specs/2026-10-20-cockpit-tui-design.md`

## Global Constraints

- Package rooting: every module imports as `amaterasu.agent.tui.<x>`; entry `python3 -m amaterasu.agent.tui <apex>`. Tests run from inside the repo (`conftest.py` roots imports).
- Deterministic only — **no LLM calls, no network** from any TUI code or the pause-gate (spec NG5).
- Reuse existing files/APIs; never create a parallel state store (spec AG1). Controls write `copilot-control.json` / `directives.jsonl` via the existing `copilot_control` / `directives` modules only.
- Render only already-scrubbed events; never re-fetch or re-derive scrubbed data (spec AG2).
- `seed_host` is mandatory on every directive (`directives.append_directive` raises without it; a hostless directive can't be scope-gated).
- Phase list comes from `config.PHASES` at runtime (currently `recon, fingerprint, triage, battery, cve_analyst, hunt, auth_hunt, strix_exploit, validate, report`) — do not hardcode.
- The pause-gate must never block a run that has no control file (headless-safe).

## Review Focus

- **Missing/empty `events.jsonl` while attached** — operator attaches before the run writes anything; the reader must return `[]` and the app must render "waiting for run", never crash. → Task 2.
- **Partial/malformed JSONL line mid-append** — tailing mid-write yields an incomplete last line; reader must skip bad lines and leave an unterminated trailing line for the next poll. → Task 2.
- **Headless run with no control file** — `pause_wait` must return immediately (no block, no emit) when `operator_paused` is False. → Task 1.
- **Direct with no host** — operator submits a hint with no host; must surface a friendly error, not a `ValueError` traceback. → Task 4 (wrapper raises), Task 6 (app catches + shows footer error).
- **Large, run-spanning `events.jsonl`** — must seek by byte size (not re-read from 0) and slice the current run from the last `session_start`; feed retains a bounded ring of rows. → Task 2.

---

### Task 1: Explicit-pause helper + orchestrator pause-gate

**Files:**
- Modify: `agent/copilot_control.py` (add `operator_paused`, `pause_wait`)
- Modify: `agent/orchestrator.py` (insert one gate call at the hunt boundary, ~line 1742, immediately before the `# Steering: drain operator directives` block)
- Test: `agent/tests/test_pause_gate.py`

**Interfaces:**
- Produces:
  - `copilot_control.operator_paused(apex_dir) -> bool` — `True` iff the control file exists AND holder == `"operator"`.
  - `copilot_control.pause_wait(apex_dir, *, sleep_fn, emit_fn=None, poll_s=1.0, is_paused_fn=None) -> None` — while paused (default `is_paused_fn=operator_paused`), call `sleep_fn(poll_s)`; emit `"paused"` once on entry and `"resumed"` once on exit via `emit_fn(type)` if given; return when not paused.
- Consumes (orchestrator): existing `elog` (EventLog) and `apex.dir`.

- [ ] **Step 1: Write failing tests** in `agent/tests/test_pause_gate.py`:
  - `test_operator_paused_false_when_no_file(tmp_path)` → `operator_paused(tmp_path) is False`.
  - `test_operator_paused_true_when_operator_holds(tmp_path)` → after `set_holder(tmp_path,"operator")`, `operator_paused` is True; after `set_holder(tmp_path,"agent")`, False.
  - `test_pause_wait_returns_immediately_when_not_paused(tmp_path)` → `sleep_fn` never called, `emit_fn` never called.
  - `test_pause_wait_blocks_then_resumes()` → inject `is_paused_fn` returning `[True, True, False]` on successive calls and a counting `sleep_fn`; assert `sleep_fn` called twice and `emit_fn` received exactly `["paused","resumed"]` in order.
- [ ] **Step 2: Run** `python3 -m pytest agent/tests/test_pause_gate.py -v` → FAIL (AttributeError: operator_paused / pause_wait).
- [ ] **Step 3: Implement** `operator_paused` and `pause_wait` in `agent/copilot_control.py`. `pause_wait` default `is_paused_fn = lambda: operator_paused(apex_dir)`; emit `"paused"` before the first sleep only if it will block, `"resumed"` only if it blocked.
- [ ] **Step 4: Run** the tests → PASS.
- [ ] **Step 5: Insert the gate** in `agent/orchestrator.py` immediately before the hunt-boundary directive drain (the `if "hunt" in phases:` steering block at ~1742): `copilot_control.pause_wait(apex.dir, sleep_fn=time.sleep, emit_fn=lambda t: elog.emit(t, phase="hunt"))`. Add the `copilot_control` import (and `time` if absent). Add `test_hunt_boundary_gate_is_noop_without_control_file` asserting that a `run(... --mock)`-style invocation (reuse the existing mock orchestrator fixture) emits no `paused` event when no control file exists — OR, if the mock fixture is heavy, assert the insert site calls `pause_wait` by a targeted check. Prefer reusing the existing mock run test harness in `agent/tests/`.
- [ ] **Step 6: Run** `python3 -m pytest agent/tests/test_pause_gate.py agent/tests -k "pause or mock" -v` → PASS.
- [ ] **Step 7: Commit** `feat(agent): explicit-pause gate at hunt boundary (operator_paused/pause_wait)`.

---

### Task 2: Tailing event datasource

**Files:**
- Create: `agent/tui/__init__.py` (empty package marker)
- Create: `agent/tui/datasource.py`
- Test: `agent/tui/tests/__init__.py`, `agent/tui/tests/test_datasource.py`

**Interfaces:**
- Produces:
  - `find_last_session_start_offset(path: Path) -> int` — byte offset of the last line whose parsed `type == "session_start"`, else `0`.
  - `read_new_lines(path: Path, last_size: int) -> tuple[list[str], int]` — complete newline-terminated lines added after `last_size`; returns `(lines, new_size)` where `new_size` excludes any trailing partial line. `([], last_size)` if file missing/shrunk/empty.
  - `class EventSource(path: Path, *, from_session_start: bool = True)` with `poll() -> list[dict]` (parsed events since last poll, skipping malformed lines), `reset_full() -> None` (re-read whole file next poll), and `load_state(apex_dir: Path) -> dict` + `load_host_states(apex_dir: Path) -> list[dict]` (thin reads of `state.json` / per-host `state.json`, `{}`/`[]` if absent). On construction with `from_session_start`, initial `last_size` is `find_last_session_start_offset(path)`.

- [ ] **Step 1: Write failing tests** in `agent/tui/tests/test_datasource.py`:
  - `test_read_new_lines_missing_file(tmp_path)` → `([], 0)`.
  - `test_read_new_lines_only_new_bytes(tmp_path)` → write 2 lines, read from 0, then append a 3rd; second `read_new_lines(path, new_size)` returns only the 3rd line and the correct size (proves seek-by-size, not re-read).
  - `test_read_new_lines_leaves_partial(tmp_path)` → file ending without `\n`: the partial line is excluded and `new_size` stops before it; after completing the line, next read returns it.
  - `test_eventsource_poll_skips_malformed(tmp_path)` → a line of `not json` between two valid events is skipped; valid events parse.
  - `test_eventsource_from_session_start(tmp_path)` → file with events, a `session_start`, then more events; a fresh `EventSource(..., from_session_start=True).poll()` returns only events at/after the last `session_start`; after `reset_full()`, poll returns all.
  - `test_load_state_absent(tmp_path)` → `{}`.
- [ ] **Step 2: Run** `python3 -m pytest agent/tui/tests/test_datasource.py -v` → FAIL.
- [ ] **Step 3: Implement** `datasource.py`. Reuse the dashboard's seek trick (open `rb`, `seek(last_size)`, read, split on `\n`, keep trailing partial). Parse with `json.loads` guarded by try/except. `session_start` offset: scan line byte-offsets once.
- [ ] **Step 4: Run** the tests → PASS.
- [ ] **Step 5: Commit** `feat(tui): tailing event datasource with session-slicing`.

---

### Task 3: Thinking-line composer

**Files:**
- Create: `agent/tui/thinking.py`
- Test: `agent/tui/tests/test_thinking.py`

**Interfaces:**
- Consumes: parsed events (list[dict]) from Task 2.
- Produces: `compose_thinking(events: list[dict], *, phase: str | None = None, host: str | None = None) -> str` — a single line. Picks the most recent relevant event (priority: `reasoning` → `tool_run` → `consult` → `hypothesis` → `pivot` → `host_abandoned`) and renders `now: <verb phrase>` plus ` (next: <next_action/vuln_class>)` when available; falls back to `phase: <phase>` (or `"idle"`) when no relevant event exists.

- [ ] **Step 1: Write failing tests** in `agent/tui/tests/test_thinking.py`:
  - `test_reasoning_event_renders_now_and_next()` → event `{"type":"reasoning","detail":{"summary":"IDOR on /api/v2/user","confidence":0.6,"next_action":"idor"}}` → string contains `"now:"`, `"IDOR on /api/v2/user"`, `"conf 0.6"`, `"next: idor"`.
  - `test_tool_run_event_renders()` → `{"type":"tool_run","host":"x","detail":{"tool":"katana","target":"https://x"}}` → contains `"katana"` and `"x"`.
  - `test_fallback_to_phase_when_no_signal()` → `compose_thinking([], phase="recon")` → contains `"recon"`.
  - `test_most_recent_wins()` → list with an older `tool_run` then a newer `reasoning` → reasoning is rendered.
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement** `compose_thinking` (pure string assembly; iterate events newest-first).
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(tui): plain-language thinking-line composer`.

---

### Task 4: Control wrappers (pause / resume / direct)

**Files:**
- Create: `agent/tui/controls.py`
- Test: `agent/tui/tests/test_controls.py`

**Interfaces:**
- Consumes: `agent.copilot_control` (`set_holder`, `operator_paused` from Task 1), `agent.directives` (`append_directive`).
- Produces:
  - `pause(apex_dir) -> None` → `set_holder(apex_dir, "operator")`.
  - `resume(apex_dir) -> None` → `set_holder(apex_dir, "agent")`.
  - `is_paused(apex_dir) -> bool` → `operator_paused(apex_dir)`.
  - `send_direction(apex_dir, *, seed_host: str, vuln_class: str | None = None, hint: str | None = None) -> dict` → `append_directive(apex_dir, {"seed_host": seed_host, "vuln_class": vuln_class, "hint": hint, "source_node": "tui"})`; propagates `ValueError` when `seed_host` is empty.

- [ ] **Step 1: Write failing tests** in `agent/tui/tests/test_controls.py`:
  - `test_pause_then_is_paused(tmp_path)` → `pause`; `is_paused` True; `resume`; `is_paused` False.
  - `test_send_direction_appends_wellformed(tmp_path)` → returns a dict with `seed_host`, `status=="pending"`, `source_node=="tui"`; file has one pending directive.
  - `test_send_direction_requires_host(tmp_path)` → `send_direction(tmp_path, seed_host="")` raises `ValueError`.
- [ ] **Step 2: Run** → FAIL (depends on Task 1's `operator_paused`; sequence Task 1 before Task 4).
- [ ] **Step 3: Implement** `controls.py` (thin wrappers).
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(tui): operator control wrappers (pause/resume/direct)`.

---

### Task 5: Textual cockpit app, entry point, dep, docs

**Files:**
- Modify: `requirements.txt` (add `textual>=0.80`)
- Create: `agent/tui/app.py`, `agent/tui/__main__.py`
- Create: `agent/tui/README.md`
- Modify: `CLAUDE.md` (add the launch command to the Commands block)
- Test: `agent/tui/tests/test_app_smoke.py`

**Interfaces:**
- Consumes: Task 2 `EventSource`, Task 3 `compose_thinking`, Task 4 `controls`, plus `config.PHASES`, `telemetry.compute_health`/`host_health`/`host_phase`, `cost_report.analyze_run`.
- Produces: `CockpitApp(apex: str)` (Textual `App` subclass) and `main(argv=None) -> int` in `__main__.py` resolving `TARGETS_DIR/<apex>`.

- [ ] **Step 1: Write failing smoke test** `agent/tui/tests/test_app_smoke.py`:
  - `test_app_constructs_and_composes()` → using Textual's `App.run_test()` async harness (`pytest.mark.asyncio` or `anyio`), construct `CockpitApp("demo")` against a `tmp_path` targets dir seeded with a small `events.jsonl` (incl. a `session_start`, a `tool_run`, a `reasoning`); mount, assert the thinking line widget renders a non-empty string and the phase strip lists `config.PHASES`. Mark `slow` if it needs the Textual runtime.
  - `test_main_missing_apex_exits_nonzero(tmp_path, capsys)` → `main(["no-such-apex"])` returns non-zero and prints a friendly "no run found".
- [ ] **Step 2: Run** `python3 -m pytest agent/tui/tests/test_app_smoke.py -v` → FAIL.
- [ ] **Step 3: Add `textual>=0.80` to `requirements.txt` and install** (`python3 -m pip install 'textual>=0.80'`).
- [ ] **Step 4: Implement** `app.py` + `__main__.py`:
  - Header/phase strip from `config.PHASES` with the current phase highlighted + a spinner while health is `running` (G2, G7).
  - A one-line thinking banner from `compose_thinking` (G3), refreshed on a ~250–500ms `set_interval` that drains `EventSource.poll()` into a bounded ring buffer (R2).
  - Views switchable by number keys (`1` Activity feed of `tool_run`, `2` Thinking timeline of `reasoning`, `3` Findings/Evidence, `4` Hosts table via `host_health`/`host_phase`, `5` Cost via `cost_report.analyze_run`). `enter` on an Activity row opens the referenced `evidence/tool_N.txt` (G4/G5).
  - Footer keybindings: `p` pause (`controls.pause`), `r` resume, `d` direct (opens a small form: host [required], vuln_class, hint → `controls.send_direction`; on `ValueError` show a footer error, R-focus #4), `h` toggle full-history (`EventSource.reset_full`), `q` quit.
  - `main`: resolve dir; absent → friendly message + return 1; else run the app.
- [ ] **Step 5: Run** the smoke test → PASS. Then `python3 -m pytest agent/tui/tests -v` (whole TUI suite) → PASS.
- [ ] **Step 6: Docs** — `agent/tui/README.md` (what it shows, keybindings, Phase-2 note) and a line in `CLAUDE.md` Commands: `python3 -m amaterasu.agent.tui <apex>  # live cockpit TUI (attach to a run)`.
- [ ] **Step 7: Commit** `feat(tui): Textual cockpit app, entry point, textual dep, docs`.

---

### Task 6: Full-suite gate + branch wrap

**Files:** none new (verification task).

- [ ] **Step 1: Run** `python3 -m pytest agent/tests agent/tui/tests -q` → all PASS (xdist ok). Confirm no existing test regressed from the orchestrator edit.
- [ ] **Step 2:** Manual smoke (optional, non-blocking): `python3 -m amaterasu.agent.tui <some-existing-apex-in-targets>` renders without crashing against a finished run.
- [ ] **Step 3: Commit** any fixups; branch ready for whole-branch code review.
