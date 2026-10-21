# Perceive→Think→Act Loop + qwen Active-Exploration Mini-Bot — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the shared `run_loop()` capture→analyze→decide→act primitive (Track 1), close the `BrowserBackend.fill()` gap it needs, and build the qwen-driven active-exploration mini-bot (Track 2) on top of it, wired as a default orchestrator phase.

**Architecture:** Four dependency-ordered slices. (1) Add `fill(uid, value)` to `BrowserBackend` + its 3 concrete backends — a small, isolated Protocol change. (2) `agent/perceive_think_act.py`'s `run_loop()` — capture/analyze/decide/act, provider-injected, scope-gated, fail-safe, with timing-jitter + wander-tracking + rate/cooldown as first-class `act`-time concerns. (3) `agent/explore_bot.py` — the mini-bot's goal/campaign layer calling `run_loop()` repeatedly, writing discovered surface/hypotheses to the existing blackboard. (4) Orchestrator wiring — new default `--phases` token. Each slice is independently testable with fakes (`--mock`-style injection, no live browser/Ollama in tests).

**Tech Stack:** Python 3.10, pytest, this repo's existing `BrowserBackend` Protocol / `LLMProvider` Protocol / `HybridProvider` / `ScopeGate` / `EventLog` / blackboard `Subdomain`.

**Spec:**
- `docs/superpowers/specs/2026-10-21-perceive-think-act-loop-design.md` (Track 1)
- `docs/superpowers/specs/2026-10-21-qwen-active-exploration-bots-design.md` (Track 2, has the operator's "Decisions" section — phase ships default-on, Ollama-breaker fallback alternates deepseek-flash/haiku, no self-delete, real-account use is fine)

**Working location:** primary checkout `/home/lucas/projects/bug-bounty/amaterasu`, branch `feat/cockpit-tui` (current branch — this is where Lightpanda phase 1+2 and `copilot.py` already live, commit `74a5fcf`). Do NOT attempt this on `main` in `.claude/worktrees/ff/amaterasu` — that branch does not have the Lightpanda work yet; reconciling the two branches is a separate, already-tracked item (Track 3's design doc, Open Question 1) and out of scope here.

## Global Constraints

- Every real browser action goes through `ScopeGate.allows()` before it fires, unconditionally, regardless of model tier (spec anti-goal #1).
- Every browser session opens ONLY via `get_browser_backend()` — never construct `LightpandaBackend`/`CDPBackend`/`AgentBrowserBackend` directly (spec constraint, matches `lightpanda_probe.py`'s existing discipline).
- Nothing in this plan raises into its caller on a backend/provider/parse failure — every failure degrades to a documented safe-default result (`LoopResult.status`, a `"stop"` Decision, a skipped step), mirroring `agent/lightpanda_probe.py`'s existing fail-safe pattern.
- `model_tier` passed to `run_loop` is a `config.py` constant (e.g. `MODEL_CHEAP`), never a bare model-id string — the provider resolves the tier, the loop stays model-agnostic (spec constraint).
- Operator decisions already locked (spec "Decisions" section, do not re-litigate): Ollama-breaker fallback alternates `deepseek-flash`/`haiku` by default; bot-created content is left in place, no self-delete; ships as a default `--phases` token from the start; real-account use is permitted without restriction.
- Builder defaults for items the spec explicitly left open (do not invent different numbers): `N_WANDER` = 2–4 screens, `K_HAMMER`/`T_HAMMER` = 3 requests per 5-minute window per normalized endpoint, stopping = `F=1` (one full create→view→edit flow) composed with a no-new-knowledge streak `M=4` and a hard backstop `max_iterations=25` (belt-and-suspenders, per both specs' own suggestion).
- Values this bot types into any field must be benign/plausible — never attack-shaped. `agent/payload_gate.py`'s `check(text)` deny-list is the deterministic backstop on every typed value, even though none should ever trip it by construction.

## Review Focus

- **A provider reply that isn't valid JSON or doesn't match the `Decision` schema** (`agent/dispatch.extract_json` returns `None`, or returns a dict missing a required key) — must degrade to `action: "stop"`, never raise. Pinned in Task 3.
- **A `Decision.target` that resolves to an out-of-scope URL** — `gate_action`-equivalent must refuse it (not execute it) before any backend call, regardless of the model's confidence. Pinned in Task 4.
- **A backend method raising mid-action** (`navigate`/`click`/`fill` throwing, e.g. closed session, stale uid) — the step must record a failed result and the loop must decide to continue or stop via its normal stopping logic, never propagate. Pinned in Task 4 and Task 5.
- **The rate/cooldown tracker actually refusing, not just logging, a 4th hit on the same normalized endpoint inside the window** — a tracker that records but doesn't block is a silent no-op of the anti-detection requirement. Pinned in Task 4.
- **The Ollama circuit breaker tripping mid-bot-session** — the bot's provider call must keep working by alternating `deepseek-flash`/`haiku`, not silently stop producing decisions or crash the session. Pinned in Task 6.

---

### Task 1: `BrowserBackend.fill(uid, value)` — close the Protocol gap

**Files:**
- Modify: `agent/browser_backend.py` (`BrowserBackend` Protocol ~line 15-27, `CDPBackend` ~38-80, `AgentBrowserBackend` ~83-126, `LightpandaBackend` ~129-177)
- Modify: `agent/lightpanda_browser.py` (`LightpandaSession` — add a `fill` method alongside its existing `click`)
- Test: `agent/tests/test_browser_backend_fill.py`

**Interfaces:**
- Produces: `BrowserBackend.fill(self, uid: str, value: str) -> None` on the Protocol and all 3 concrete backends. Mirrors each backend's own existing `click(uid)` transport call, with an added `value`/text argument — same uid semantics each backend's `click` already uses (a DOM-snapshot ref for CDP/Lightpanda, a CSS-selector string for AgentBrowserBackend).

- [ ] **Step 1: Write failing tests.** `test_cdp_backend_fill_calls_live_fill_tool`: a fake `.live` recording calls; `CDPBackend(fake_live).fill("uid1", "hello")` then assert the fake recorded a call named `"fill"` with `{"uid": "uid1", "value": "hello"}` (mirror `click`'s existing test fixture shape — check `agent/tests/test_browser_backend.py` for the existing click test pattern and copy it). `test_agent_browser_backend_fill_calls_session`: fake `.session`, assert `agent_browser_fill` called with `{"selector": "uid1", "value": "hello"}` (mirrors `click`'s `{"selector": uid}`). `test_lightpanda_backend_fill_delegates_to_session`: fake `.session` with a `fill(uid, value)` spy, assert `LightpandaBackend(fake_session).fill("uid1", "hello")` calls it with the same args.
- [ ] **Step 2: Run, verify FAIL** (`AttributeError`/`fill not found`).
- [ ] **Step 3: Implement.** Add `fill` to the Protocol (one-line stub like the others). `CDPBackend.fill`: `self._live.call("fill", {"uid": uid, "value": value})` (chrome-devtools-mcp already exposes a `fill` tool — same call shape as `click`/`evaluate`). `AgentBrowserBackend.fill`: `self._session.call("agent_browser_fill", {"selector": uid, "value": value})`. `LightpandaBackend.fill`: `self._session.fill(uid, value)` — add the corresponding `LightpandaSession.fill(self, uid: str, value: str) -> None` in `agent/lightpanda_browser.py`, following the exact pattern of its existing `click(self, uid)` method (read it first, mirror its CDP input-event dispatch for a text-input value instead of a click event).
- [ ] **Step 4: Run, verify PASS.**
- [ ] **Step 5: Commit** `feat(browser): add fill(uid, value) to BrowserBackend Protocol + all 3 backends`.

---

### Task 2: `Capture` — the perceive stage

**Files:**
- Create: `agent/perceive_think_act.py`
- Test: `agent/tests/test_perceive_think_act.py`

**Interfaces:**
- Produces: `@dataclass Capture(url: str, dom: str, network_tail: list[dict], step_index: int)` and `_capture(backend, *, step_index: int, since=None) -> Capture`.

- [ ] **Step 1: Write failing tests.** `test_capture_builds_from_backend`: a fake backend with `current_url`/`snapshot_dom`/`observe_network` returning canned values; assert `_capture(fake, step_index=0)` returns a `Capture` with those exact fields. `test_capture_degrades_on_backend_exception`: fake backend whose `snapshot_dom` raises; assert `_capture` returns a `Capture` with `dom=""` (not a raised exception) and the other fields still populated from the methods that didn't raise. Same for `observe_network` raising → `network_tail=[]`.
- [ ] **Step 2: Run, verify FAIL.**
- [ ] **Step 3: Implement** `Capture` (plain `@dataclass`) and `_capture`: call `backend.current_url()`, `backend.snapshot_dom()`, `backend.observe_network(since=since)` each in its own `try/except Exception`, defaulting to `""`/`""`/`[]` respectively on failure (mirror `lightpanda_probe.py`'s per-call try/except style, not one big try around all three — a DOM failure shouldn't also blank the URL).
- [ ] **Step 4: Run, verify PASS.**
- [ ] **Step 5: Commit** `feat(agent): Capture dataclass + _capture() for the perceive stage`.

---

### Task 3: `Decision` — the analyze/decide stage

**Files:**
- Modify: `agent/perceive_think_act.py`
- Test: `agent/tests/test_perceive_think_act.py` (extend)

**Interfaces:**
- Consumes: `Capture` (Task 2), `agent.dispatch.extract_json(text: str)`, an injected `provider` satisfying `agent.provider.LLMProvider.complete(prompt, *, model, max_turns, timeout, tools_on, thinking=None) -> str`.
- Produces: `@dataclass Decision(action: str, target: str | None, value: str | None, rationale: str, confidence: float, new_knowledge: list[str])` and `_analyze(capture: Capture, *, goal: str, history: list[dict], provider, model: str) -> Decision`.

- [ ] **Step 1: Write failing tests.** `test_analyze_parses_valid_decision`: a fake `provider.complete` returning a fenced ` ```json ` block matching the schema; assert `_analyze(...)` returns a `Decision` with those exact field values. `test_analyze_unparseable_reply_is_a_clean_stop`: fake provider returning plain non-JSON text; assert the returned `Decision` has `action == "stop"` and a non-empty `rationale` (e.g. `"unparseable reply"`) — NOT a raised exception. `test_analyze_provider_exception_is_a_clean_stop`: fake provider whose `.complete` raises; same assertion. `test_analyze_rejects_decision_missing_required_fields`: fake provider returning valid JSON but missing `"action"`; same clean-stop assertion (mirrors `copilot.decide_action`'s `action.get("action") not in _ACTIONS` guard — reuse that validation shape, not a new one).
- [ ] **Step 2: Run, verify FAIL.**
- [ ] **Step 3: Implement.** `Decision` dataclass. `_analyze` builds a prompt from `goal`, `capture.dom`, a bounded slice of `history` (last N entries — cap at, say, the last 8 steps so a cheap model's context isn't crowded; this number is a builder default, not pinned by either spec), asking for exactly one fenced JSON block (same "ONE action as JSON, nothing else" convention as `copilot.decide_action`'s prompt — read that function first and mirror its style, including instructing the model that wandering to an adjacent in-scope screen instead of the shortest path is a legitimate choice, per the spec's "non-linear navigation as a decide-time option" requirement). Call `provider.complete(prompt, model=model, max_turns=1, timeout=120, tools_on=False)` inside `try/except Exception` → clean stop on any exception. Parse with `extract_json`; if the result isn't a dict or is missing `action`/`rationale`/`confidence` → clean stop (`action="stop"`, rationale names why). Valid `action` values: `"click" | "type" | "navigate" | "submit" | "wait" | "stop"` — an unrecognized action string is also a clean stop.
- [ ] **Step 4: Run, verify PASS.**
- [ ] **Step 5: Commit** `feat(agent): Decision dataclass + _analyze() judgment call, fail-safe on any parse/provider error`.

---

### Task 4: Act — scope gate, timing jitter, wander tracking, rate/cooldown

**Files:**
- Modify: `agent/perceive_think_act.py`
- Test: `agent/tests/test_perceive_think_act.py` (extend)

**Interfaces:**
- Consumes: `Decision` (Task 3), `agent.scope_gate.ScopeGate.allows(host_or_url: str) -> bool`, `agent.browser_backend.BrowserBackend` (incl. `fill` from Task 1).
- Produces:
  - `default_jitter() -> float` (seconds to sleep; a builder-chosen distribution — e.g. `random.uniform(2, 6)` most of the time, with a ~1-in-6 chance of `random.uniform(20, 45)` to mimic a reading pause — these exact numbers are the builder's conservative starting default per both specs, not operator-pinned).
  - `class RateTracker` with `allow(key: tuple) -> bool` and `record(key: tuple) -> None`, in-memory per-instance, default window `T_HAMMER=300` seconds / threshold `K_HAMMER=3` (per Global Constraints).
  - `_act(decision: Decision, backend, *, scope_gate, jitter_fn, rate_tracker, wander_state: dict) -> dict` returning `{"acted": bool, "blocked_reason": str | None, "result": ...}`.

- [ ] **Step 1: Write failing tests.**
  - `test_act_blocks_out_of_scope_navigate`: a `ScopeGate`-like fake whose `allows` returns `False`; a `navigate` decision; assert `_act(...)` returns `acted=False, blocked_reason="out-of-scope"` and the fake backend's `navigate` was NEVER called.
  - `test_act_executes_in_scope_navigate_and_sleeps`: in-scope fake gate, a fake `jitter_fn` spy, fake backend; assert `backend.navigate` was called with the decision's target AND `jitter_fn` was called before it (order matters — assert via a shared call-order list).
  - `test_act_type_action_calls_fill`: a `"type"` decision with `target="uid1", value="hello"`; assert `backend.fill("uid1", "hello")` was called.
  - `test_act_backend_exception_is_a_failed_step_not_a_raise`: fake backend whose `navigate` raises; assert `_act` returns `acted=False` with a `blocked_reason` naming the error, and does NOT propagate.
  - `test_rate_tracker_blocks_4th_hit_in_window`: `RateTracker(k=3, window_s=300)`; call `.record(key)` 3 times then `.allow(key)` → `False`; a 4th-but-different key → `True`.
  - `test_act_refuses_action_whose_endpoint_is_rate_limited`: pre-load a `RateTracker` so the decision's normalized target is already at its limit; assert `_act` returns `blocked_reason` naming the rate limit and the backend method is NOT called.
- [ ] **Step 2: Run, verify FAIL.**
- [ ] **Step 3: Implement.**
  - `default_jitter`: as specified above.
  - `RateTracker`: a `dict[tuple, list[float]]` of hit timestamps per key; `allow` prunes timestamps older than `window_s` then checks `len(remaining) < k`; `record` appends `time.monotonic()` (inject a `now_fn` for testability, default `time.monotonic`).
  - `_act`: for `action in ("navigate", "submit")` with a URL-shaped `target`, check `scope_gate.allows(target)` first — `False` → return blocked `"out-of-scope"`, no backend call. For `action == "wait"` or `"stop"` → no backend call, `acted=False`, no block reason (a deliberate no-op, not a refusal). Otherwise: normalize a rate-tracking key from `(action, crawl.normalize_path(target) if target else "")` (import `agent.crawl.normalize_path` — reuse, don't re-implement per the spec's explicit instruction), check `rate_tracker.allow(key)` — `False` → blocked `"rate-limited"`. Then call `jitter_fn()` then `time.sleep(jitter_fn_result)` (or have `jitter_fn` itself sleep — builder's call on where the actual `time.sleep` lives, as long as it's injectable/mockable in tests via a fake that returns `0` and is spied on for call-order). Then dispatch: `"navigate"` → `backend.navigate(target)`; `"click"` → `backend.click(target)`; `"type"` → `backend.fill(target, value)`; `"submit"` → `backend.click(target)` (submitting a form via its submit control is just a click in this Protocol — no separate submit primitive exists or is needed). Wrap the actual backend call in `try/except Exception` → failed step, not a raise. On success, `rate_tracker.record(key)`.
- [ ] **Step 4: Run, verify PASS.**
- [ ] **Step 5: Commit** `feat(agent): _act() — scope gate, timing jitter, and rate/cooldown enforcement around every browser action`.

---

### Task 5: `run_loop()` — tying the 4 stages together + stopping condition

**Files:**
- Modify: `agent/perceive_think_act.py`
- Test: `agent/tests/test_perceive_think_act.py` (extend)

**Interfaces:**
- Consumes: Tasks 2–4's `_capture`/`_analyze`/`_act`, `agent.browser_backend.get_browser_backend`.
- Produces:
  ```python
  @dataclass
  class LoopResult:
      status: str            # "completed" | "stopped" | "blocked" | "error"
      steps: list[dict]
      knowledge: list[str]
      cost_usd: float
      why: str

  def run_loop(host: str, goal: str, *, scope_gate, provider, model_tier=MODEL_CHEAP,
               backend_factory=get_browser_backend, max_iterations: int = 25,
               no_progress_limit: int = 4, jitter_fn=None, rate_tracker=None,
               auth_ctx: dict | None = None, event_log=None) -> LoopResult: ...
  ```

- [ ] **Step 1: Write failing tests.**
  - `test_run_loop_stops_at_max_iterations`: a fake provider whose `_analyze` (via a monkeypatched decide) always returns a non-"stop" action with `new_knowledge` each time (so the no-progress counter never trips); assert the loop runs exactly `max_iterations` steps and `LoopResult.status == "stopped"`.
  - `test_run_loop_stops_on_model_stop_decision`: fake provider's reply decodes to `action: "stop"` on step 2; assert `len(steps) == 2` (the stop step is recorded) and `status == "completed"`.
  - `test_run_loop_stops_on_no_progress_streak`: fake provider returns decisions with empty `new_knowledge` for `no_progress_limit` consecutive steps; assert the loop stops exactly at that count with `status == "stopped"`, `why` naming "no new knowledge".
  - `test_run_loop_applies_auth_ctx_cookies_before_first_navigate`: fake backend with a `set_cookies` spy; `auth_ctx={"cookies": {...}, "domain": "x.test"}`; assert `set_cookies` was called before the first `navigate`/action.
  - `test_run_loop_backend_open_failure_returns_error_status`: `backend_factory` raises; assert `LoopResult.status == "error"`, `steps == []`, no exception propagates.
  - `test_run_loop_always_closes_backend`: fake backend with a `close` spy; run a normal 2-step loop; assert `close()` was called exactly once even though the loop didn't fail.
  - `test_run_loop_knowledge_is_the_union_of_all_steps`: two steps each returning distinct `new_knowledge` lists; assert `LoopResult.knowledge` contains both, deduped if overlapping.
- [ ] **Step 2: Run, verify FAIL.**
- [ ] **Step 3: Implement.** `run_loop`: open backend via `backend_factory()` inside `try/except` → `LoopResult(status="error", ...)` on failure. If `auth_ctx`, call `backend.set_cookies(auth_ctx.get("cookies") or {}, auth_ctx.get("domain", ""))` before the loop (best-effort, wrapped). Loop up to `max_iterations`: `_capture` → `_analyze` (pass a bounded tail of the running `history` list) → if `decision.action == "stop"`: append the step, break with `status="completed"` → else `_act` → append `{capture_summary: capture.url, decision: decision, acted: ..., blocked_reason: ...}` to `steps` and `history`; extend `knowledge` (dedup) with `decision.new_knowledge`; track a `no_progress` counter (reset to 0 on any non-empty `new_knowledge`, increment otherwise) — hitting `no_progress_limit` breaks with `status="stopped", why="no new knowledge for N steps"`. After the loop (any exit), `finally: backend.close()` guarded by its own `try/except`. `cost_usd` sums `getattr(provider, "last_cost_usd", 0.0)` per step if the provider exposes it (builder's call on the exact attribute name — check `agent/provider.py`/`ollama_provider.py` for whatever cost-tracking attribute already exists and reuse it; if none exists at this layer, `cost_usd=0.0` is an acceptable v1 default, note this as a TODO comment, don't invent a new cost-tracking mechanism here).
- [ ] **Step 4: Run, verify PASS.**
- [ ] **Step 5: Commit** `feat(agent): run_loop() — the full capture/analyze/decide/act primitive with stopping conditions`.

---

### Task 6: Mini-bot — `agent/explore_bot.py`

**Files:**
- Create: `agent/explore_bot.py`
- Test: `agent/tests/test_explore_bot.py`

**Interfaces:**
- Consumes: `agent.perceive_think_act.run_loop`/`LoopResult` (Task 5), `agent.ollama_provider.HybridProvider`, `agent.config.MODEL_CHEAP`.
- Produces: `def explore_host(host: str, *, scope_gate, provider, auth_ctx=None, event_log=None, backend_factory=get_browser_backend, n_wander=2, hammer_k=3, hammer_window_s=300, no_progress_limit=4, flow_cap=1, max_iterations=25) -> dict` returning `{"status": ..., "surface_added": int, "suspected_added": int, "why": ...}`.

- [ ] **Step 1: Write failing tests.**
  - `test_explore_host_wanders_before_first_write_action`: inject a fake `run_loop` (monkeypatch the module-level call, or inject via a parameter if the plan's signature allows it — builder's call on whether `run_loop` itself is injectable here for testability; if not injectable, test via a fake `provider`/`backend_factory` combo that drives `run_loop` end-to-end with canned decisions) that records the `goal` string passed on the first call; assert the goal text instructs wandering before writing (e.g. contains "browse" or "visit other screens" language) — this is a prompt-content assertion, keep it loose (substring/keyword check, not an exact string match).
  - `test_explore_host_stops_after_flow_cap_reached`: a fake `run_loop` returning a `LoopResult` whose `knowledge` signals "one flow completed" after the first call; assert `explore_host` does not call `run_loop` a second time once `flow_cap=1` is satisfied.
  - `test_explore_host_writes_discovered_surface_with_discovered_via_tag`: a fake `run_loop` result whose `steps` include a navigate to a new in-scope URL; assert the host's `Subdomain.add_surface` (inject a fake `Subdomain`-like object, or call through a small injectable `sd` parameter) received an item with `discovered_via: "active_exploration"`.
  - `test_explore_host_writes_hypothesis_to_suspected`: a fake `run_loop` result whose `knowledge` contains a hypothesis-shaped string; assert `set_suspected` received a `{"vuln_class": ..., "signal": ..., "confidence": <= 0.3, ...}` entry (low, advisory confidence per the spec).
  - `test_explore_host_degrades_cleanly_on_run_loop_error`: fake `run_loop` returns `LoopResult(status="error", ...)`; assert `explore_host` returns `{"status": "error", ...}` and does NOT raise.

- [ ] **Step 2: Run, verify FAIL.**
- [ ] **Step 3: Implement.** `explore_host` builds a goal string instructing: wander `n_wander` screens first, then attempt one create→view→edit flow using plausible benign values (the bot does not hardcode field values itself — it instructs the model, via the goal/prompt, to generate realistic-but-fake data; the exact fake-data-generation prompt wording is the builder's call per the spec's own "Left to the builder" list). Calls `run_loop(host, goal, scope_gate=scope_gate, provider=provider, model_tier=MODEL_CHEAP, backend_factory=backend_factory, max_iterations=max_iterations, no_progress_limit=no_progress_limit, auth_ctx=auth_ctx, event_log=event_log, jitter_fn=..., rate_tracker=RateTracker(k=hammer_k, window_s=hammer_window_s))` — repeat up to `flow_cap` times (stop early once the result signals a completed flow). After each `run_loop` call, walk `result.steps` for any `navigate`/`submit` actions that `acted=True` and convert each into a `crawl.to_endpoint`-shaped surface item (reuse, don't reinvent — pass through `crawl.to_endpoint`/`endpoint_key` exactly like `copilot.observe_once` does) tagged `discovered_via: "active_exploration"`, written via `add_surface`. Walk `result.knowledge` strings that look like a hypothesis (the exact heuristic for "this knowledge string is a testable hypothesis vs. just an FYI note" is the builder's call — a reasonable default: treat every `new_knowledge` entry as a hypothesis candidate and emit one `suspected` entry per entry, confidence capped at `0.3` per the spec's explicit advisory-confidence requirement) via `set_suspected`.
- [ ] **Step 4: Run, verify PASS.**
- [ ] **Step 5: Commit** `feat(agent): explore_bot.explore_host() — qwen-driven active exploration, writes to blackboard surface/suspected`.

---

### Task 7: Ollama-breaker fallback alternation (deepseek-flash/haiku)

**Files:**
- Modify: `agent/ollama_provider.py` (wherever `HybridProvider`'s circuit-breaker fallback currently always picks DeepSeek — read the class first to find the exact fallback branch)
- Test: `agent/tests/test_ollama_provider.py` (extend existing tests, or the relevant provider test file — check what already exists for the breaker before adding a parallel test file)

**Interfaces:**
- Consumes: existing `HybridProvider` breaker-trip state (`LOCAL_DEAD_CONSECUTIVE_CAP`).
- Produces: once the breaker has latched for a given `HybridProvider` instance, successive `MODEL_CHEAP` calls alternate between a `deepseek-flash`-backed completion and a `claude`-haiku-backed completion (every other call, or whatever alternation scheme is simplest given the existing fallback call site — builder's call on exact alternation mechanics: e.g. a toggle bit on the instance, incrementing a call counter and checking `% 2`).

- [ ] **Step 1: Write failing test.** `test_hybrid_provider_alternates_fallback_after_breaker_trips`: force the breaker to latch (3 consecutive local failures, matching however the existing breaker tests already force this — reuse that fixture), then make 2 more `MODEL_CHEAP` calls; assert the two calls' underlying delegate were NOT both the same fallback (one went to a deepseek-flash-shaped delegate, the other to a haiku-shaped delegate — inspect via whatever the existing provider-selection telemetry/attribute already exposes, e.g. a recorded `model`/`provider_used` field on the emitted `provider_hybrid` event).
- [ ] **Step 2: Run, verify FAIL** (today it should always pick the same fallback — confirm this is the actual current behavior by reading the code before writing the assertion, so the test's "before" state is accurate, not assumed).
- [ ] **Step 3: Implement.** Add the alternating toggle at the exact point `HybridProvider` currently falls back post-breaker-trip. A `claude` Haiku-backed provider needs to exist as a constructable delegate — check whether `agent/provider.py`'s `ClaudeCodeProvider` (or equivalent) already supports a `haiku` model id; if it does, this is just passing a different model string to an existing class, not writing a new provider class.
- [ ] **Step 4: Run, verify PASS.** Also run the existing `test_ollama_provider.py`/breaker test suite in full to confirm no regression to the non-alternating paths (every other cheap-tier consumer in the pipeline that relies on the breaker's existing single-fallback behavior must still work identically when `explore_bot`/`run_loop` are not the caller — if the alternation is scoped to a NEW opt-in flag rather than changed pipeline-wide, note that scoping decision here instead and adjust Step 3 to add the flag, defaulting OFF for existing callers and ON for `explore_bot`'s own `HybridProvider` instance).
- [ ] **Step 5: Commit** `feat(provider): alternate deepseek-flash/haiku fallback after the Ollama circuit breaker trips`.

---

### Task 8: Orchestrator phase wiring

**Files:**
- Modify: `agent/config.py` (`PHASES` list)
- Modify: `agent/orchestrator.py` (wherever `_battery_phase`-style phase dispatch lives — add the analogous `_explore_bot_phase` call, gated `if "explore_bot" in phases`)
- Test: `agent/tests/test_orchestrator_phases.py` (or wherever phase-gating is already tested — check first), `agent/tests/test_phase_wiring_consistency.py` if that file exists on this branch (it was added on `main` tonight in a different worktree — if it's not present on `feat/cockpit-tui` yet, skip updating it and note that in the commit message rather than guessing its content)

**Interfaces:**
- Consumes: `agent.explore_bot.explore_host` (Task 6).
- Produces: `"explore_bot"` as a new entry in `config.PHASES` (default-on, per the operator's Decisions), and orchestrator dispatch that calls `explore_host` once per live subdomain when the phase is active — mirroring `_battery_phase`'s per-apex dispatch shape (read `_battery_phase` first, match its signature style: `in_scope`, `send_fn`-or-`provider`, `elog` params).

- [ ] **Step 1: Write failing test.** `test_explore_bot_is_a_default_phase`: `from amaterasu.agent.config import PHASES; assert "explore_bot" in PHASES`. `test_orchestrator_dispatches_explore_bot_when_in_phases`: a `--mock`-style orchestrator `run()` call with `phases=["explore_bot"]` and a fake `explore_host` monkeypatched in; assert it was called once per subdomain in a pre-seeded `apex.state["subdomains"]`.
- [ ] **Step 2: Run, verify FAIL.**
- [ ] **Step 3: Implement.** Add `"explore_bot"` to `PHASES` at a sensible position (after `battery`, since both are deterministic/cheap pre-hunt signal producers conceptually, though this one is LLM-driven — exact position is a builder call; after `triage` and before `cve_analyst` is reasonable since its surface/suspected output should be visible to cve_analyst/hunt). Add the dispatch block in `orchestrator.py`'s `run()`, gated `if "explore_bot" in phases:`, calling `explore_bot.explore_host(...)` per subdomain with the run's existing `scope_gate`/`provider`/`event_log`, inside a `try/except Exception` so one host's exploration failure doesn't abort the run (same posture as every other optional-signal phase).
- [ ] **Step 4: Run, verify PASS.** Run the full `agent/tests` suite to confirm no regression (this touches `PHASES`, which other code may enumerate — grep for `PHASES` usages first per tonight's own "wiring checklist" lesson, and update any other hardcoded phase list this branch has, the same class of bug fixed earlier tonight for `battery`).
- [ ] **Step 5: Commit** `feat(orchestrator): wire explore_bot as a default phase`.

---

## Self-Review

**Spec coverage:** Task 1 covers the Protocol gap (qwen-bots spec, Constraints). Tasks 2–5 cover the full loop spec (Capture/Decision/Act/stopping/interface contract). Task 6 covers the mini-bot's wander/hammer/knowledge-write/scope boundary. Task 7 covers the operator's Ollama-breaker decision. Task 8 covers the operator's default-phase decision. Not covered by this plan (explicitly out of scope per the specs' own "Left to the builder"/backlog sections, correctly deferred): exact timing-jitter tuning beyond the starting default, a dedicated replay-log viewer, cross-run rate-tracker persistence, vision-escalation, and an explicit write-action allow-list — all backlog items gated on live-run measurement, not missing plan coverage.

**Type consistency:** `Decision`/`Capture`/`LoopResult` field names are used identically across Tasks 2–6 (`new_knowledge`, `blocked_reason`, `knowledge`, `status`). `RateTracker.allow`/`.record` signature is consistent between Task 4 (definition) and Task 6 (construction).

**Proportion:** this plan is longer than usual because it threads 2 specs together across a real Protocol change — each task still reduces to a handful of signatures + test names, no step carries a full function body beyond the one-liners the spec itself pins (jitter shape, dispatch mapping).
