# TUI Cockpit Redesign Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn `agent/tui/` from a 3-event-type viewer into a diagnostic cockpit that answers "is it stuck, finished, or broken?" at a glance, surfaces the run's reasoning in Portuguese prose, and replaces the web dashboard.

**Architecture:** Three additive telemetry emissions (`agent_id`, real `parent`, `llm_call_start`) make agent identity and liveness observable facts rather than heuristics. An incremental aggregator folds events into derived state once (cold fold + tail) instead of re-parsing the whole log every 300 ms. `app.py` decomposes into per-view widgets over a persistent host/agent roster. Narration is deterministic templating (zero LLM); only the chat calls a provider, and it writes to its own log so run cost stays clean.

**Tech Stack:** Python 3, Textual (TCSS + `reactive` + `@work`), pytest with dependency injection, `agent/provider.py` `LLMProvider` Protocol (DeepSeek default, `FakeProvider` in tests).

**Spec:** `docs/superpowers/specs/2026-10-23-tui-cockpit-redesign-design.md`

## Global Constraints

- **Package rooting.** Repo dir *is* the package `amaterasu`. Run tests from INSIDE the repo: `cd amaterasu && python3 -m pytest agent/tui/tests`. `conftest.py` roots imports — no `PYTHONPATH` prefix.
- **Injectable dependencies.** Every external dep (provider, clock, event path, control files) is injectable, so `--mock` and tests stay honest. Follow the existing `agent/tui/` injection style.
- **Deterministic-first.** Reach for an LLM only where judgment is unavoidable. Narration, liveness, diagnostics, aggregation are all pure code.
- **No new control channel.** Steering goes through `copilot_control.set_holder` and `directives.append_directive` only.
- **Scope gate stays sovereign.** No TUI path may bypass it. The LLM proposes; code decides.
- **Language.** UI strings and narration in **Portuguese**. Event-type tokens, vuln classes, tool names, all code, comments, commit messages in **English**.
- **Read-mostly.** The TUI never writes to `targets/<apex>/events.jsonl`. Chat telemetry goes to `targets/<apex>/cockpit.jsonl`.
- **Visual system** (spec §11): borders only on popups/modals; max 3-4 colors on screen; never color a whole line, only the badge; color always paired with a glyph; TCSS file with theme tokens (`$accent`, `$warning`, `$error`, `$success`, `$text-muted`), never hex at call sites; respect `NO_COLOR` and `TERM=dumb`.
- **Never render a stored lie** (anti-goal A1). All liveness is computed from event age at render time.
- **Commit scoping.** Stage explicit paths. Never `git add -A` — the working tree holds unrelated in-flight work.

## Review Focus

Five failure modes the spec implies but no task's happy-path tests cover. Each has a test assigned to the task that owns the code.

1. **Corrupted or truncated `events.jsonl`.** This repo has already shipped a telemetry-corruption bug (`session.scrub` short-value redaction). A malformed line must be skipped, not crash the cockpit. → Task 5.
2. **Chat provider unavailable** (no API key, HTTP 402 no-balance, timeout). The repo has already lost an eval run to a silent 402. The chat must fail loudly and visibly in its own pane while the rest of the TUI keeps working. → Task 16.
3. **Empty or never-started run.** An apex directory with no `events.jsonl`, or one containing zero events. Every panel must render its designed empty state naming an action, not blank or crash. → Task 7.
4. **Terminal narrower than the layout, and resize mid-run.** Today the phase strip overflows silently and there are zero breakpoints. → Task 6.
5. **Very large cold log (>25 MB) on a finished run.** Opening a post-mortem must not block the UI thread for seconds. → Task 5.

---

## File Structure

**New:**

| File | Responsibility |
|---|---|
| `agent/tui/liveness.py` | `compute_status`, per-phase thresholds. Pure. |
| `agent/tui/aggregate.py` | Incremental fold: events → derived state. Cold fold + tail + snapshot. |
| `agent/tui/theme.py` | Semantic style table + glyph alphabet + theme roles. |
| `agent/tui/narrate.py` | Deterministic PT-BR prose registry, one renderer per event type. Pure. |
| `agent/tui/chat.py` | Chat context assembly, citation, proposed-action cards. |
| `agent/tui/cockpit.tcss` | Stylesheet, breakpoints. |
| `agent/tui/views/*.py` | One widget per view: `activity`, `reasoning`, `findings`, `leads`, `health`, `cost`. |
| `agent/tui/widgets/*.py` | `chrome.py` (header + phase strip), `roster.py`, `statusbar.py`, `confirm.py`. |

**Modified:** `agent/tui/app.py` (becomes a thin shell), `agent/telemetry.py`, `agent/provider.py`, `agent/dispatch.py`, `agent/orchestrator.py`, `agent/tui/thinking.py`.

**Kept untouched:** `agent/tui/datasource.py`, `controls.py`, `picker.py`, `__main__.py`.

**Removed (last task only):** `dashboard/`.

---

### Task 1: Preserve the in-flight dashboard work

No tests — this is a preservation chore that must happen before anything else, per spec §12 step 1. The working tree holds uncommitted dashboard frontend work the operator wants kept.

**Files:**
- Commit only: `dashboard/frontend/src/components/Timeline.jsx`, `dashboard/frontend/src/components/nodes/NodeCard.jsx`, `dashboard/frontend/src/explain.js`, `dashboard/frontend/src/eventDisplay.js`, `docs/superpowers/plans/2026-10-21-dashboard-event-label-dedup.md`

- [ ] **Step 1: Inspect what is actually uncommitted in `dashboard/`**

Run: `git status --short dashboard/ && git diff --stat dashboard/`
Confirm the four source files above are the full set. If other dashboard files are dirty, include them; if any listed file is already clean, drop it.

- [ ] **Step 2: Commit those paths and nothing else**

```bash
git add dashboard/frontend/src/components/Timeline.jsx \
        dashboard/frontend/src/components/nodes/NodeCard.jsx \
        dashboard/frontend/src/explain.js \
        dashboard/frontend/src/eventDisplay.js \
        docs/superpowers/plans/2026-10-21-dashboard-event-label-dedup.md
git commit -m "feat(dashboard): land event label dedup work before cockpit migration"
```

- [ ] **Step 3: Verify those paths are clean and unrelated work is untouched**

Run: `git status --short dashboard/`
Expected: empty. Then `git status --short | head -30` — the pre-existing unrelated modifications (CLAUDE.md, agent/battery/, arsenal/skills/, docs/) must still be listed as dirty.

---

### Task 2: Telemetry — `agent_id` and real `parent`

Spec §5.1 items 1 and 3. Both are additive fields on the emit path; no pipeline logic changes.

**Files:**
- Modify: `agent/telemetry.py` (the `emit` signature and record construction)
- Modify: `agent/dispatch.py`, `agent/orchestrator.py` (pass identity and parent at dispatch sites)
- Test: `agent/tests/test_telemetry.py`

**Interfaces:**
- Produces: `EventLog.emit(..., agent_id: str | None = None, parent: str | None = None)` writing both keys into the record when not None. A stable `agent_id` format of `"{role}:{host}:{seq}"` (e.g. `hunt·idor` renders from `role=hunt`, `vuln_class=idor`), readable by `aggregate.py` in Task 5.

- [ ] **Step 1: Write the failing tests**

```python
def test_emit_records_agent_id_and_parent():
    log = EventLog(tmp_path / "events.jsonl")
    root = log.emit(type="phase_start", phase="hunt")
    child = log.emit(type="tool_run", agent_id="hunt:api.example.com:1", parent=root)
    rec = read_last(tmp_path / "events.jsonl")
    assert rec["agent_id"] == "hunt:api.example.com:1"
    assert rec["parent"] == root

def test_emit_omits_agent_id_when_absent():
    # back-compat: old readers must not see a null key appear
    rec = emit_and_read(type="recon_done")
    assert "agent_id" not in rec
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_telemetry.py -k "agent_id" -v`
Expected: FAIL — `emit()` got an unexpected keyword argument `agent_id`.

- [ ] **Step 3: Add `agent_id` and `parent` to `EventLog.emit` in `agent/telemetry.py`**

Both keyword-only, default `None`, omitted from the written record when `None` so existing logs and readers are unaffected.

- [ ] **Step 4: Thread identity and parent through the dispatch sites**

In `agent/dispatch.py` `run_agent` and the `orchestrator.py` phase calls for `recon`, `fingerprint`, `triage`, `battery`, `cve_analyst`, `hunt`, `auth_hunt`, `strix_exploit`, `validate`, `report`, and the consult path: build the `agent_id` once per dispatched agent and pass it plus the spawning event's id as `parent` on every event that agent emits. Grep for existing `parent=` call sites first — about ten already exist on the validate path; match their style.

- [ ] **Step 5: Write and run an integration test over a mock run**

```python
def test_mock_run_emits_connected_agent_tree():
    events = run_orchestrator_mock(apex="example.com")
    hunts = [e for e in events if e.get("agent_id", "").startswith("hunt:")]
    assert hunts, "hunt agents must carry agent_id"
    assert all(e.get("parent") for e in hunts), "every hunt event needs a parent edge"
```

Run: `python3 -m pytest agent/tests -k "telemetry or agent_tree" -v`
Expected: PASS

- [ ] **Step 6: Run the full agent suite for regressions**

Run: `python3 -m pytest agent/tests`
Expected: PASS, no new failures.

- [ ] **Step 7: Commit**

```bash
git add agent/telemetry.py agent/dispatch.py agent/orchestrator.py agent/tests/test_telemetry.py
git commit -m "feat(telemetry): emit agent_id and real parent edges"
```

---

### Task 3: Telemetry — `llm_call_start` / `llm_call` pair

Spec §5.1 item 2. Without an open event, an agent mid-inference emits nothing and crosses the stall threshold — the exact lie anti-goal A1 forbids.

**Files:**
- Modify: `agent/provider.py` (`_emit_llm_call` and its caller)
- Test: `agent/tests/test_provider.py`

**Interfaces:**
- Produces: `llm_call_start` emitted before the request with `detail.call_id`; the existing `llm_call` emitted after, carrying the same `call_id`. `liveness.py` (Task 4) pairs them.

- [ ] **Step 1: Write the failing test**

```python
def test_llm_call_emits_start_then_end_with_same_call_id():
    provider = ClaudeCodeProvider(emit=recorder, transport=fake_transport)
    provider.complete(prompt="x", model="m")
    starts = [e for e in recorder.events if e["type"] == "llm_call_start"]
    ends = [e for e in recorder.events if e["type"] == "llm_call"]
    assert len(starts) == len(ends) == 1
    assert starts[0]["detail"]["call_id"] == ends[0]["detail"]["call_id"]

def test_llm_call_start_emitted_even_when_call_raises():
    with pytest.raises(ProviderError):
        provider_that_raises.complete(prompt="x", model="m")
    assert any(e["type"] == "llm_call_start" for e in recorder.events)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_provider.py -k "llm_call_start" -v`
Expected: FAIL — no `llm_call_start` events recorded.

- [ ] **Step 3: Emit the open event in `agent/provider.py`**

Generate the `call_id` before the request, emit `llm_call_start`, and pass the same id to the existing post-response emission. This is the hot path for every phase — keep it to one extra write, no extra allocation beyond the id.

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_provider.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add agent/provider.py agent/tests/test_provider.py
git commit -m "feat(telemetry): emit llm_call_start so inference is distinguishable from a stall"
```

---

### Task 4: `liveness.py` — computed status

Spec §5. Pure function, no I/O, no Textual import.

**Files:**
- Create: `agent/tui/liveness.py`
- Test: `agent/tui/tests/test_liveness.py`

**Interfaces:**
- Produces:
  - `PHASE_THRESHOLDS: dict[str, int]` — seconds: `recon 180, fingerprint 60, triage 90, battery 120, cve_analyst 120, hunt 240, auth_hunt 240, strix_exploit 300, validate 180, report 120`.
  - `Status` enum/`Literal`: `"active" | "thinking" | "starting" | "stalled" | "inactive"`.
  - `compute_status(entity: EntityState, now: float) -> tuple[Status, str]` returning status and a short PT-BR context string (`"parado 14m"`, `"pensando"`, `""`).
  - `GLYPHS: dict[Status, str]` → `active ▶`, `thinking ◉`, `starting ◎`, `stalled ■`, `inactive ○`.
  - `EntityState` dataclass: `kind` (`"host" | "agent"`), `id`, `phase`, `last_event_ts`, `last_event_type`, `has_verdict: bool`, `open_llm_call: bool`, `open_mcp_retry: bool`, `spawned_ts`.

- [ ] **Step 1: Write the failing tests**

```python
def test_recent_event_is_active():
    assert compute_status(state(phase="hunt", last_event_ts=now-10), now)[0] == "active"

def test_silent_past_phase_threshold_without_verdict_is_stalled():
    s, ctx = compute_status(state(phase="hunt", last_event_ts=now-900, has_verdict=False), now)
    assert s == "stalled"
    assert "15m" in ctx

def test_silent_past_threshold_with_verdict_is_inactive_not_stalled():
    # the distinction that solves the operator's problem
    s, _ = compute_status(state(phase="hunt", last_event_ts=now-900, has_verdict=True), now)
    assert s == "inactive"

def test_open_llm_call_is_thinking_not_stalled():
    s, _ = compute_status(state(phase="hunt", last_event_ts=now-900, open_llm_call=True), now)
    assert s == "thinking"

def test_open_mcp_retry_is_not_stalled():
    assert compute_status(state(phase="hunt", last_event_ts=now-900, open_mcp_retry=True), now)[0] != "stalled"

def test_spawned_with_no_own_event_is_starting():
    assert compute_status(state(last_event_ts=None, spawned_ts=now-5), now)[0] == "starting"

def test_thresholds_are_per_phase_not_global():
    old = now - 150
    assert compute_status(state(phase="recon", last_event_ts=old), now)[0] == "active"
    assert compute_status(state(phase="fingerprint", last_event_ts=old), now)[0] == "stalled"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tui/tests/test_liveness.py -v`
Expected: FAIL — `No module named 'amaterasu.agent.tui.liveness'`

- [ ] **Step 3: Implement `agent/tui/liveness.py`**

Precedence order matters and the tests pin it: `starting` (no own event yet) → `thinking` (open LLM call) → busy-but-quiet (open MCP retry, within watchdog bounds: MCP 90 s, API 120 s) → `inactive` (verdict present) → `stalled` (over threshold) → `active`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tui/tests/test_liveness.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add agent/tui/liveness.py agent/tui/tests/test_liveness.py
git commit -m "feat(tui): add computed liveness with per-phase stall thresholds"
```

---

### Task 5: `aggregate.py` — incremental fold

Spec §9 and §14 decision 9. Replaces the whole-file re-parse that costs 106 ms of every 300 ms tick on an 8.4 MB log.

**Files:**
- Create: `agent/tui/aggregate.py`
- Test: `agent/tui/tests/test_aggregate.py`

**Interfaces:**
- Consumes: `datasource.EventSource` (byte-offset tail, unchanged), `liveness.EntityState`.
- Produces:
  - `RunState` dataclass with `hosts: dict[str, EntityState]`, `agents: dict[str, EntityState]`, `findings: list`, `leads: list`, `cost: CostState`, `health: HealthState`, `event_count: int`, `phase: str`.
  - `Aggregator.cold_fold(path) -> RunState` — one full pass over a finished or in-progress log.
  - `Aggregator.apply(events: Iterable[dict]) -> RunState` — folds new tailed events into the running state.
  - `Aggregator.snapshot_path(apex) -> Path` and `load_snapshot`/`save_snapshot`, keyed by `(file_size, mtime)` so a stale snapshot is rejected.

- [ ] **Step 1: Write the failing tests**

```python
def test_cold_fold_then_apply_equals_cold_fold_of_everything():
    # the core invariant: incremental must not drift from full
    a = Aggregator(); a.cold_fold(first_half_path)
    a.apply(second_half_events)
    assert a.state == Aggregator().cold_fold(full_path)

def test_apply_does_not_rescan_prior_events(counting_parser):
    a = Aggregator(); a.cold_fold(path)
    before = counting_parser.lines_read
    a.apply([one_new_event])
    assert counting_parser.lines_read - before == 1

def test_malformed_line_is_skipped_not_fatal():     # Review Focus 1
    state = Aggregator().cold_fold(path_with_truncated_json_line)
    assert state.event_count == 2   # the two valid records either side

def test_cold_fold_of_large_log_stays_under_budget():   # Review Focus 5
    t = timeit(lambda: Aggregator().cold_fold(generated_50k_event_log))
    assert t < 2.0

def test_snapshot_roundtrip_and_staleness():
    a.save_snapshot(); assert load_snapshot(apex).state == a.state
    append_event(path); assert load_snapshot(apex) is None
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tui/tests/test_aggregate.py -v`
Expected: FAIL — module not found.

- [ ] **Step 3: Implement `agent/tui/aggregate.py`**

One handler per event family folding into `RunState`. The fold is append-only — no handler may re-scan history. Unknown event types still bump `event_count` and refresh the emitting entity's `last_event_ts`, so an unmodelled type can never make an agent look stalled.

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tui/tests/test_aggregate.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add agent/tui/aggregate.py agent/tui/tests/test_aggregate.py
git commit -m "feat(tui): add incremental aggregator with cold fold and snapshot"
```

---

### Task 6: `theme.py` + `cockpit.tcss` + breakpoints

Spec §11. The current TUI has 11 lines of CSS and zero responsiveness.

**Files:**
- Create: `agent/tui/theme.py`, `agent/tui/cockpit.tcss`
- Test: `agent/tui/tests/test_theme.py`

**Interfaces:**
- Produces:
  - `STYLES: dict[str, str]` — semantic names only (`phase_running`, `agent_stalled`, `finding_critical`, `evidence_weak`, `gate_denied`, `input_empty`, …) mapping to Textual theme tokens, never hex.
  - `badge(style_name: str, glyph: str, text: str) -> Text` — the single call site that applies color. Enforces "color only the badge" and "color always paired with a glyph".
  - `breakpoint_for(width: int) -> Literal["tiny","narrow","compact","full","wide"]` with boundaries `<40 / 40-60 / 60-100 / 100-140 / >140`.
  - `roster_width(total: int) -> int` = `clamp(total // 3, 20, 36)`.
  - `colors_enabled(env) -> bool` honoring `NO_COLOR` and `TERM=dumb`.

- [ ] **Step 1: Write the failing tests**

```python
def test_breakpoints_match_spec_boundaries():
    assert [breakpoint_for(w) for w in (39, 40, 59, 60, 99, 100, 139, 140)] == \
           ["tiny","narrow","narrow","compact","compact","full","full","wide"]

def test_roster_width_clamped():
    assert roster_width(60) == 20 and roster_width(300) == 36 and roster_width(90) == 30

def test_no_color_env_disables_color_but_keeps_glyph():   # Review Focus 4 (partly)
    t = badge("agent_stalled", "■", "hunt·xss", env={"NO_COLOR": "1"})
    assert "■" in t.plain and t.style == ""

def test_no_style_uses_a_raw_hex_value():
    assert not any(v.startswith("#") for v in STYLES.values())
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tui/tests/test_theme.py -v`
Expected: FAIL — module not found.

- [ ] **Step 3: Implement `theme.py` and write `cockpit.tcss`**

The TCSS defines layout for each breakpoint class: `tiny` renders only a message, `narrow` collapses the roster to a `tab`-toggled overlay, `compact` and up show roster + content side by side. Spacing scale `xs=1 / sm=2 / md=4 / lg=6 / xl=8`; no border on the outer frame, `─`/`╌` rules for separation.

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tui/tests/test_theme.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add agent/tui/theme.py agent/tui/cockpit.tcss agent/tui/tests/test_theme.py
git commit -m "feat(tui): add semantic style table, theme roles and breakpoints"
```

---

### Task 7: Shell — chrome, roster, status bar, view switching

Spec §4. `app.py` becomes a thin shell; this is the task that makes the stalled agent visible without navigation (G1).

**Files:**
- Create: `agent/tui/widgets/chrome.py`, `agent/tui/widgets/roster.py`, `agent/tui/widgets/statusbar.py`
- Modify: `agent/tui/app.py` (compose + poll only; all `_refresh_*` methods move out)
- Test: `agent/tui/tests/test_shell.py`

**Interfaces:**
- Consumes: `aggregate.RunState`, `liveness.compute_status`/`GLYPHS`, `theme.badge`/`breakpoint_for`/`roster_width`.
- Produces: `Chrome.update(state)`, `Roster.update(state)` with `selected_host`/`selected_agent` reactives, `StatusBar.update(left, center, right)` enforcing the fixed three-zone contract.

- [ ] **Step 1: Write the failing tests**

```python
async def test_stalled_agent_visible_without_navigating(pilot):
    # G1: no key pressed, roster already shows it
    app = Cockpit(state=state_with_stalled_agent("hunt:www:1", age=840))
    async with app.run_test() as p:
        assert "■" in p.app.query_one(Roster).render_text()
        assert "1 travado" in p.app.query_one(StatusBar).render_text()

async def test_status_bar_truncates_center_before_hints():
    bar = StatusBar(width=60); bar.update(left="● hunting", center="x"*200, right="? ajuda")
    assert bar.render_text().endswith("? ajuda")

async def test_phase_strip_truncates_instead_of_overflowing():
    assert len(Chrome(width=50).render_phase_strip()) <= 50

async def test_poll_does_not_call_parse_events(monkeypatch):
    # the perf regression guard
    monkeypatch.setattr(telemetry, "parse_events", boom)
    await run_one_poll(app_with_new_events)

async def test_empty_run_renders_named_action_not_blank():   # Review Focus 3
    app = Cockpit(state=RunState.empty())
    async with app.run_test() as p:
        assert "5" in p.app.query_one(StatusBar).render_text()  # empty state names an action

async def test_resize_below_forty_columns_shows_message():   # Review Focus 4
    async with Cockpit().run_test(size=(30, 20)) as p:
        assert "estreito" in p.app.screen.render_text()
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tui/tests/test_shell.py -v`
Expected: FAIL — widgets not found.

- [ ] **Step 3: Implement the three widgets and rewrite `app.py` as a shell**

`app.py` keeps: compose, the poll worker, bindings, and view switching. Everything that renders moves to a widget. The poll worker is `@work(exclusive=True)` and calls `Aggregator.apply` on tailed events only — `telemetry.parse_events` and `cost_report.analyze_run` must not appear in the poll path. Route ticks to the visible view only. Replace `view.clear()` + full rebuild with incremental append over a ring buffer so scroll position and selection survive.

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tui/tests -v`
Expected: PASS, including the 54 pre-existing tests.

- [ ] **Step 5: Commit**

```bash
git add agent/tui/widgets/ agent/tui/app.py agent/tui/tests/test_shell.py
git commit -m "refactor(tui): decompose app into chrome, roster and status bar widgets"
```

---

### Task 8: Activity view

Spec §6.1. All 58 event types, not 3.

**Files:**
- Create: `agent/tui/views/activity.py`
- Test: `agent/tui/tests/test_view_activity.py`

**Interfaces:**
- Consumes: `aggregate.RunState`, `theme.badge`.
- Produces: `ActivityView.update(state)`, `ActivityView.set_filter(text)`, `PAGE_LIMIT = 50`.

- [ ] **Step 1: Write the failing tests**

```python
def test_renders_event_types_beyond_the_old_three():
    rows = ActivityView().rows_for(state_with(["battery_oracle","policy_deny","hunt_verdict"]))
    assert {r.type for r in rows} == {"battery_oracle","policy_deny","hunt_verdict"}

def test_unknown_event_type_still_renders_a_row():
    assert ActivityView().rows_for(state_with(["some_future_type"]))

def test_filter_reports_matched_over_loaded():
    v = ActivityView(); v.update(state_with_100_events); v.set_filter("idor")
    assert v.filter_badge() == "[7/100]"

def test_empty_filter_result_uses_input_empty_style():
    v.set_filter("zzzz"); assert v.filter_style() == "input_empty"

def test_never_materializes_more_than_page_limit():
    v.update(state_with_19000_events); assert len(v.visible_rows()) <= 50
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tui/tests/test_view_activity.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `agent/tui/views/activity.py`**

One line per event: time · agent · type badge · target · result. Color on the badge only. Incremental search on `/` with in-row match highlighting.

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tui/tests/test_view_activity.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add agent/tui/views/activity.py agent/tui/tests/test_view_activity.py
git commit -m "feat(tui): add activity view covering all event types"
```

---

### Task 9: Reasoning view — causal tree and swimlanes

Spec §6.2 (a) and (b). Two axes of the same data, `t` cycles.

**Files:**
- Create: `agent/tui/views/reasoning.py`
- Test: `agent/tui/tests/test_view_reasoning.py`

**Interfaces:**
- Consumes: `agent_id` and `parent` from Task 2; `agent/graph.py`'s existing derivation for edges.
- Produces: `ReasoningView.mode` reactive (`"tree" | "lanes" | "narrative" | "chat"`), `cycle_mode()`, `ReasoningView.tree(state)`, `ReasoningView.lanes(state, window_s)`.

- [ ] **Step 1: Write the failing tests**

```python
def test_tree_nests_hunt_agents_under_their_parent():
    t = ReasoningView().tree(state_with_parent_edges)
    assert t.child("strategist").children_ids() == ["hunt:api:1", "hunt:api:2", "hunt:www:3"]

def test_tree_falls_back_to_flat_when_parent_missing():
    assert len(ReasoningView().tree(state_without_parents).roots()) == 3

def test_lane_marks_stalled_span_continuously():
    lane = ReasoningView().lanes(state_with_stalled_agent)["hunt:www:3"]
    assert lane.endswith("■" + "═" * lane.count("═")) and lane.count("═") > 0

def test_mode_cycles_through_four_modes():
    v = ReasoningView()
    assert [v.cycle_mode() for _ in range(4)] == ["lanes","narrative","chat","tree"]

def test_enter_on_node_exposes_raw_event():
    assert ReasoningView().raw_event_for(node_id)["type"] == "hunt_verdict"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tui/tests/test_view_reasoning.py -v`
Expected: FAIL

- [ ] **Step 3: Implement tree and lanes in `agent/tui/views/reasoning.py`**

Lane markers: `▶` active, `▪` tool, `⚠` weak evidence, `◆` consult, `■` stalled, `═` continuing stall. Time window scales to terminal width; `h`/`l` pan.

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tui/tests/test_view_reasoning.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add agent/tui/views/reasoning.py agent/tui/tests/test_view_reasoning.py
git commit -m "feat(tui): add causal tree and swimlane reasoning modes"
```

---

### Task 10: `narrate.py` — deterministic PT-BR prose

Spec §7. Zero LLM. Seeded from the `explain.js` mapping committed in Task 1.

**Files:**
- Create: `agent/tui/narrate.py`
- Modify: `agent/tui/views/reasoning.py` (narrative mode)
- Read for reference: `dashboard/frontend/src/explain.js`, `dashboard/frontend/src/eventDisplay.js`
- Test: `agent/tui/tests/test_narrate.py`

**Interfaces:**
- Produces: `narrate(event: dict, ctx: NarrationContext) -> Paragraph | None`; `Paragraph` carries `ts`, `agent_id`, `text`, `tone` (`"neutral"|"weak"|"stalled"|"finding"`), `source_event_id`. `REGISTRY: dict[str, Renderer]`, `register(event_type)` decorator.

- [ ] **Step 1: Write the failing tests**

```python
def test_narration_is_first_person_portuguese():
    p = narrate({"type":"hunt_start","detail":{"lead":"/v1/users/{id}","vuln_class":"idor"}}, ctx)
    assert p.text.startswith("Peguei o lead")

def test_stalled_agent_narration_states_the_inference_and_its_basis():
    p = narrate_stall(agent_id="hunt:www:3", silent_for=840, last_type="mcp_retry")
    assert "14 minutos" in p.text and "mcp_retry" in p.text and p.tone == "stalled"

def test_unregistered_event_type_gets_readable_generic_text_not_none():
    assert narrate({"type":"brand_new_type","detail":{"k":"v"}}, ctx) is not None

def test_narration_makes_no_llm_call(forbidden_provider):
    narrate_all(every_event_type_fixture, ctx)   # fails if provider is touched

def test_every_paragraph_links_its_source_event():
    assert all(p.source_event_id for p in narrate_all(fixture, ctx))
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tui/tests/test_narrate.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `agent/tui/narrate.py`**

One registered renderer per event type, ported from `explain.js`'s event→label mapping and rewritten in the agent's first-person Portuguese voice. Priority order for coverage: `battery_oracle`, `director`, `reflection`, `hunt_verdict`, `impact_check`, `policy_deny`, `consult`, `payload_forge`, `loop_detected`, `tool_degraded`, `lead_unreachable`, `human_needed`. Everything else gets the generic renderer.

- [ ] **Step 4: Wire narrative mode into `ReasoningView`**

`f` filters by agent; `↵` opens the raw event behind a paragraph. Auto-follow tail with a `▾ ao vivo` indicator, pausing follow when the user scrolls up.

- [ ] **Step 5: Run tests to verify they pass**

Run: `python3 -m pytest agent/tui/tests/test_narrate.py agent/tui/tests/test_view_reasoning.py -v`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add agent/tui/narrate.py agent/tui/views/reasoning.py agent/tui/tests/test_narrate.py
git commit -m "feat(tui): add deterministic Portuguese narration of run events"
```

---

### Task 11: Decision chain (zoom)

Spec §6.2 (c). `↵` on any agent in tree or lanes opens its lead's chain.

**Files:**
- Modify: `agent/tui/views/reasoning.py`
- Test: `agent/tui/tests/test_decision_chain.py`

**Interfaces:**
- Produces: `chain_for(state, lead_key) -> Chain` with ordered stages `sinal`, `teoria`, `aposta`, `acao`, `evidencia`, `veredicto`; `Chain.missing_stages()`.

- [ ] **Step 1: Write the failing tests**

```python
def test_chain_orders_the_six_stages():
    assert [s.name for s in chain_for(state, "idor:/v1/users/{id}").stages] == \
           ["sinal","teoria","aposta","acao","evidencia","veredicto"]

def test_incomplete_chain_marks_missing_stages_rather_than_inventing_them():
    c = chain_for(state_mid_hunt, lead)
    assert "veredicto" in c.missing_stages()

def test_chain_navigation_wraps_across_leads():
    assert next_lead(state, current=last_lead) == first_lead
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tui/tests/test_decision_chain.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `chain_for` and the chain renderer**

Sources per stage: `sinal` ← fingerprint + `authz_leads`; `teoria` ← `director`/`reflection`; `aposta` ← `impact_bet`; `acao` ← dispatch + `payload_forge`; `evidencia` ← `battery_oracle` + `impact_check` + replay; `veredicto` ← `hunt_verdict` + `consult`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tui/tests/test_decision_chain.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add agent/tui/views/reasoning.py agent/tui/tests/test_decision_chain.py
git commit -m "feat(tui): add per-lead decision chain zoom"
```

---

### Task 12: Findings view with popup detail

Spec §6.3.

**Files:**
- Create: `agent/tui/views/findings.py`, `agent/tui/widgets/popup.py`
- Test: `agent/tui/tests/test_view_findings.py`

**Interfaces:**
- Produces: `FindingsView.update(state)`, `Popup.open(content)`/`close()` dimming the list beneath; layered escape — `esc` closes the popup first, then quits.

- [ ] **Step 1: Write the failing tests**

```python
def test_detail_opens_as_popup_over_dimmed_list():
    v.open_detail(0); assert v.popup_open and v.list_dimmed

def test_escape_closes_popup_before_quitting():
    v.open_detail(0); v.on_escape(); assert not v.popup_open and not v.app_quit_requested

def test_finding_row_shows_seven_question_gate_state():
    assert "7Q" in v.rows()[0].text
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tui/tests/test_view_findings.py -v`
Expected: FAIL

- [ ] **Step 3: Implement the findings view and popup widget**

Row: class · host · severity · 7-Q gate state. Popup: evidence, PoC path, scope-audit result.

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tui/tests/test_view_findings.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add agent/tui/views/findings.py agent/tui/widgets/popup.py agent/tui/tests/test_view_findings.py
git commit -m "feat(tui): add findings view with popup detail"
```

---

### Task 13: Leads view

Spec §6.4. `hunt_verdict` is 100% invisible today; this view answers "did it really try, or did it run out of budget?"

**Files:**
- Create: `agent/tui/views/leads.py`
- Test: `agent/tui/tests/test_view_leads.py`

**Interfaces:**
- Consumes: `hunt_verdict` fields `outcome`, `reason`, `cut_reason`, `turns_used`, `lead_key`.
- Produces: `LeadsView.update(state)`, `LeadsView.rows()`.

- [ ] **Step 1: Write the failing tests**

```python
def test_row_shows_turns_used_over_max_and_cut_reason():
    r = LeadsView().rows(state_with_verdict(turns_used=7, cut_reason="budget"))[0]
    assert "7/15" in r.text and "budget" in r.text

def test_live_lead_without_verdict_shows_as_in_progress_not_dead():
    assert LeadsView().rows(state_with_open_lead)[0].outcome == "em andamento"

def test_budget_cut_is_styled_differently_from_a_real_negative():
    rows = LeadsView().rows(state_with_both)
    assert rows[0].style != rows[1].style
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tui/tests/test_view_leads.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `agent/tui/views/leads.py`**

Columns: lead · class · host · turns · verdict · cut reason.

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tui/tests/test_view_leads.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add agent/tui/views/leads.py agent/tui/tests/test_view_leads.py
git commit -m "feat(tui): add leads view exposing why each lead died"
```

---

### Task 14: Health view and credentials modal

Spec §6.5 and §6.7. This is the direct replacement for "I ask Claude to read the logs."

**Files:**
- Create: `agent/tui/views/health.py`, `agent/tui/widgets/credentials.py`
- Test: `agent/tui/tests/test_view_health.py`

**Interfaces:**
- Consumes: `aggregate.HealthState`, `liveness.compute_status`.
- Produces: `HealthView.sections() -> list[Section]` in fixed order: `travados`, `ferramentas`, `loops`, `portoes`, `egress`, `mcp`, `orcamento`, `humano`. `CredentialsModal.submit(creds)` writing through the same path `dashboard/backend` used.

- [ ] **Step 1: Write the failing tests**

```python
def test_sections_render_in_fixed_order_even_when_empty():
    assert [s.name for s in HealthView().sections(empty_state)] == \
           ["travados","ferramentas","loops","portoes","egress","mcp","orcamento","humano"]

def test_empty_section_names_an_action():
    assert "Nenhum" in HealthView().sections(empty_state)[0].empty_text

def test_policy_deny_appears_with_tool_and_category():
    s = section("portoes", state_with_policy_deny(tool="sqlmap", category="aggressive"))
    assert "sqlmap" in s.text and "aggressive" in s.text

def test_critical_human_needed_is_actionable_not_transient():
    s = section("humano", state_with(human_needed(reason="token_dead", action="relogin")))
    assert s.action_key == "c" and "relogin" in s.text

def test_degraded_tool_shows_disabled_for_run():
    assert "desabilitada" in section("ferramentas", state_with_tool_degraded).text
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tui/tests/test_view_health.py -v`
Expected: FAIL

- [ ] **Step 3: Implement the health view and credentials modal**

Before writing the modal, read `dashboard/backend/main.py:83-95` for the existing credentials read/write contract and reuse it exactly — this is the one dashboard capability with no TUI equivalent.

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tui/tests/test_view_health.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add agent/tui/views/health.py agent/tui/widgets/credentials.py agent/tui/tests/test_view_health.py
git commit -m "feat(tui): add health diagnostics view and credentials modal"
```

---

### Task 15: Cost view

Spec §6.6. Fixes a wrong number currently on screen and surfaces nine already-computed fields the TUI discards.

**Files:**
- Create: `agent/tui/views/cost.py`
- Test: `agent/tui/tests/test_view_cost.py`

**Interfaces:**
- Consumes: `cost_report.analyze_run` output — but called once on cold fold, then maintained incrementally by `aggregate.py`.
- Produces: `CostView.update(state)`.

- [ ] **Step 1: Write the failing tests**

```python
def test_llm_call_count_is_real_not_length_of_top_calls():
    # app.py:238 bug: len(report['top_calls']) was labelled "llm calls"
    v = CostView(); v.update(state_with(llm_calls=312, top_calls=[1,2,3,4,5]))
    assert "312" in v.render_text() and "llm calls: 5" not in v.render_text()

def test_tool_frequency_keeps_counts_and_durations():
    assert "httpx" in t and "42" in t and "s" in t

def test_shows_cost_by_phase_and_by_host():
    assert "hunt" in t and "api.example.com" in t

def test_chat_cost_is_a_separate_labelled_line():
    assert "chat" in CostView().render_text(state_with_chat_cost(0.04))
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tui/tests/test_view_cost.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `agent/tui/views/cost.py`**

Render `cost_by_phase`, `cost_by_host`, `battery`, `loop_incidents`, `flows`, `budget.abandoned`, `capped_mid_investigation`, `phase_fanout`, `tool_frequency` with counts and durations, plus the separate chat-cost line.

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tui/tests/test_view_cost.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add agent/tui/views/cost.py agent/tui/tests/test_view_cost.py
git commit -m "fix(tui): correct llm call count and surface full cost breakdown"
```

---

### Task 16: Chat — read-only Q&A with citation

Spec §8 and §14 decision 10. Anti-goal A2: no answer without traceable evidence.

**Files:**
- Create: `agent/tui/chat.py`
- Modify: `agent/tui/views/reasoning.py` (chat mode, `i`)
- Test: `agent/tui/tests/test_chat.py`

**Interfaces:**
- Consumes: `agent/provider.py` `LLMProvider` (injected; `FakeProvider` in tests), `aggregate.RunState`.
- Produces: `ChatSession(provider, state, log_path)`; `ask(question) -> Answer` where `Answer` has `text`, `cited_event_ids: list[str]`, `cost`, `latency_s`, `error: str | None`. Writes to `targets/<apex>/cockpit.jsonl`, never `events.jsonl`.

- [ ] **Step 1: Write the failing tests**

```python
def test_answer_cites_the_events_it_used():
    a = ChatSession(FakeProvider(), state).ask("por que o xss travou?")
    assert a.cited_event_ids and all(e in state.event_ids for e in a.cited_event_ids)

def test_answer_without_citations_is_not_returned():
    a = ChatSession(ProviderReturningUnsourcedText(), state).ask("q")
    assert a.error and a.text == ""

def test_chat_writes_to_cockpit_log_not_run_log():
    ChatSession(FakeProvider(), state, log_path=cockpit).ask("q")
    assert cockpit.exists() and read(events_jsonl) == original_events_jsonl

def test_provider_failure_degrades_visibly_and_does_not_raise():   # Review Focus 2
    a = ChatSession(ProviderRaising402(), state).ask("q")
    assert a.error and "402" in a.error

def test_context_is_scoped_to_selection_not_whole_log():
    ctx = build_context(state_19000_events, focus_host="api.example.com", window_s=600)
    assert len(ctx.events) < 500
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tui/tests/test_chat.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `agent/tui/chat.py`**

Context assembly is retrieval over `RunState`, anchored on the selected host/agent and the visible time window — never the whole log in the prompt. Cheap tier by default. Each answer's header line shows model, cost and latency; `↵` opens the cited events.

- [ ] **Step 4: Wire chat mode into `ReasoningView` under `i`**

- [ ] **Step 5: Run tests to verify they pass**

Run: `python3 -m pytest agent/tui/tests/test_chat.py -v`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add agent/tui/chat.py agent/tui/views/reasoning.py agent/tui/tests/test_chat.py
git commit -m "feat(tui): add run chat with mandatory event citation"
```

---

### Task 17: Chat actions — propose, confirm, execute

Spec §8.1. v1 scope is exactly pause, resume, directive. The LLM never executes.

**Files:**
- Modify: `agent/tui/chat.py`
- Create: `agent/tui/widgets/confirm.py`
- Test: `agent/tui/tests/test_chat_actions.py`

**Interfaces:**
- Consumes: `controls.pause`/`resume`/`send_direction` (unchanged pass-throughs to `copilot_control` and `directives`).
- Produces: `ProposedAction(kind: Literal["pause","resume","directive"], target: str, args: dict, summary_pt: str)`; `ChatSession.propose(question) -> Answer` carrying `action: ProposedAction | None`; `ConfirmModal.confirm(action) -> bool`.

- [ ] **Step 1: Write the failing tests**

```python
def test_proposed_action_is_not_executed_without_confirmation(spy_controls):
    ChatSession(ProviderProposingPause(), state).propose("pausa isso")
    assert spy_controls.calls == []

def test_confirmation_executes_through_existing_control_path(spy_controls):
    confirm_and_run(action); assert spy_controls.calls == [("pause", apex)]

def test_proposal_outside_v1_scope_is_rejected():
    a = ChatSession(ProviderProposingLeadAbandon(), state).propose("abandona esse lead")
    assert a.action is None and "fora do v1" in a.text

def test_out_of_scope_host_directive_is_refused_by_code_not_llm(spy_controls):
    confirm_and_run(directive(seed_host="evil.com"))
    assert spy_controls.calls == []   # scope gate, not model judgment

def test_confirm_modal_names_the_exact_target():
    assert "api.example.com" in ConfirmModal(action).render_text()

def test_chat_originated_action_is_logged_with_authorship():
    assert read_last(cockpit_log)["detail"]["origin"] == "chat"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tui/tests/test_chat_actions.py -v`
Expected: FAIL

- [ ] **Step 3: Implement proposal, confirmation modal and execution**

An action kind outside `{pause, resume, directive}` is dropped with a Portuguese explanation; it is never passed through. Destructive confirmation uses the tinted-background modal. Apply the case-as-risk keymap convention (`p` pause / `P` kill) across the app's bindings.

- [ ] **Step 4: Add the "pausa pendente" indicator**

`pause_wait` only runs at phase boundaries, so after a confirmed pause the status bar shows `pausa pendente` with the awaited phase boundary until the holder actually takes effect — never a false "paused".

- [ ] **Step 5: Run tests to verify they pass**

Run: `python3 -m pytest agent/tui/tests -v`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add agent/tui/chat.py agent/tui/widgets/confirm.py agent/tui/tests/test_chat_actions.py
git commit -m "feat(tui): add confirm-gated chat actions over existing control paths"
```

---

### Task 18: Alerts

Spec §10. Exactly three triggers, aligned with `notify.py`'s existing policy.

**Files:**
- Modify: `agent/tui/widgets/chrome.py`, `agent/tui/app.py`
- Test: `agent/tui/tests/test_alerts.py`

**Interfaces:**
- Produces: `Chrome.alert(kind, text)` with `kind` in `{"finding","stalled","human_needed"}`; findings persist until acknowledged with `a`.

- [ ] **Step 1: Write the failing tests**

```python
def test_confirmed_finding_alert_persists_until_acknowledged():
    chrome.on_state(state_with_confirmed_finding)
    chrome.on_state(state_with_more_events)
    assert chrome.alert_visible
    chrome.acknowledge(); assert not chrome.alert_visible

def test_entity_entering_stalled_updates_status_bar_count():
    assert "1 travado" in statusbar_after(state_with_newly_stalled)

def test_critical_human_needed_opens_modal_not_banner():
    assert app_after(state_with_critical_human_needed).modal_open

def test_unconfirmed_candidate_does_not_alert():
    assert not chrome.alert_visible
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tui/tests/test_alerts.py -v`
Expected: FAIL

- [ ] **Step 3: Implement the three alert paths**

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tui/tests/test_alerts.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add agent/tui/widgets/chrome.py agent/tui/app.py agent/tui/tests/test_alerts.py
git commit -m "feat(tui): add finding, stall and human-needed alerts"
```

---

### Task 19: Retire the web dashboard

Spec §12 steps 3-5. Last task, after parity is verified.

**Files:**
- Delete: `dashboard/`
- Modify: `CLAUDE.md`, `agent/tui/README.md`, any doc referencing the dashboard
- Keep: `agent/graph.py`

- [ ] **Step 1: Verify parity before deleting anything**

Check each dashboard capability has a TUI equivalent: credentials (Task 14), evidence file reads (Task 12 popup), derived graph (Task 9 tree), target list (`picker.py`), filtered event query (Task 8 filter), websocket stream (native tail). List any gap and stop if one exists.

- [ ] **Step 2: Confirm nothing outside `dashboard/` imports from it**

Run: `rg -n "dashboard" --glob '!dashboard/**' --glob '!docs/**'`
Expected: no runtime import. `agent/graph.py` must have other consumers (the reasoning tree) — verify before assuming it is safe.

- [ ] **Step 3: Remove `dashboard/` and update docs**

```bash
git rm -r dashboard/
```

Update `CLAUDE.md`'s layout notes and architecture table, and `agent/tui/README.md`, to describe the cockpit as the single UI.

- [ ] **Step 4: Run the full suite**

Run: `python3 -m pytest {agent,arsenal,rag,plugin}/tests`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add -u && git add CLAUDE.md agent/tui/README.md
git commit -m "chore: retire web dashboard in favor of the TUI cockpit"
```

---

## Deliberately deferred

The spec's **optional periodic LLM summary** (§7, last paragraph — "nos últimos 5 min
o estrategista trocou de aposta duas vezes") has no task here. It is explicitly
optional and off the critical path, and the deterministic narration plus the chat
cover its value. Add it after the cockpit ships if the gap is felt; it would be a
small task over `ChatSession`'s provider with a timer and a kill switch.

## Verification

After Task 19, confirm against a real log before claiming completion:

- [ ] `python3 -m amaterasu.agent.tui stripchat.com` opens the finished 8.4 MB run; cold fold completes without a visible freeze.
- [ ] Poll cost measured under 10 ms with the aggregator (was 105.8 ms).
- [ ] Every one of the six views renders its empty, loaded and error states.
- [ ] Resize from 200 to 30 columns and back; no crash, no silent overflow.
- [ ] `NO_COLOR=1` and `TERM=dumb` both still legible.
- [ ] `python3 -m pytest {agent,arsenal,rag,plugin}/tests` green.
