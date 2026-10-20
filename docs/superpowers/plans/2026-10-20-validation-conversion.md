# Validation→Confirmed-Exploit Conversion Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Raise candidate→confirmed-exploit conversion by closing three coverage gaps in the validate path — residual candidates never validated, race candidates with no deterministic oracle, and genuine reflected-XSS PoCs the gate wording rejects.

**Architecture:** Extend the existing "deterministic evidence → 7-Q LLM gate" pattern (already used by `impact_validation`/`xss_probe`/battery). Two new injectable, fail-safe modules (`validate_drain`, `race_validation`) and a tightened XSS evidence block. No new LLM phase; the LLM gate still owns promote; deterministic evidence only supports or rejects.

**Tech Stack:** Python 3, pytest, existing `amaterasu.agent.replay` egress seam, `FakeProvider`.

**Spec:** `docs/superpowers/specs/2026-10-20-validation-conversion-design.md`

## Global Constraints

- Scope — modify ONLY: `agent/orchestrator.py` (`_validate_candidate`, `_validate_body`, one new validate-phase drain block), new `agent/validate_drain.py`, new `agent/race_validation.py`, `agent/xss_probe.py`. Do NOT touch the hunt loop body, `dispatch.py`, `provider.py`, `hunt_runner.py`, `config.py` width/depth, `surface_gate.py`, `browser*`, `crawl.py`, `agent_browser.py`.
- Every external seam injectable; every new module fail-safe (`try/except → None`/no-op, never raises) and egress-only transport via `replay`.
- Slice 2 burst stays `confirm=False` (read-only; `replay()`'s destructive gate refuses non-idempotent — must never be able to mutate).
- FP discipline: today's run was FP=0. Empty/null/unproven deterministic evidence must remain grounds to REJECT. New evidence only supports confirm when it is genuinely dispositive.
- Suite green offline: `cd amaterasu && CUDA_VISIBLE_DEVICES="" HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 python3 -m pytest agent/tests --timeout=90`.
- Frequent commits (one per task). No push. No `run_eval` without pinging amaterasu-52.

## Review Focus

- **Drain re-validating an already-confirmed/duplicate candidate** → must skip via `is_duplicate_finding` before spending a validate call (Task 1 test `test_drain_skips_confirmed_and_dupes`).
- **Drain unbounded on a host with many residual candidates** → token blowup; must honor a hard cap (Task 1 test `test_drain_honors_cap`).
- **Race `race_check` handed a non-idempotent (POST/PUT/…) candidate** → `burst(confirm=False)` would have every shot refused; must skip-attribute as `non_idempotent`, never emit a misleading empty verdict (Task 2 test `test_race_skip_non_idempotent`).
- **XSS probe reflection in a non-HTML response (JSON API)** → `"><xss-..>` is inert there; `html_context=False` must NOT be stated to the gate as a confirmable PoC (Task 3 test `test_xss_check_json_not_html_context`).
- **Deterministic evidence absent/None for any slice** → `_validate_body` must omit the block (no evidence) and the gate's default-reject behavior is unchanged (Task 2/3 tests `test_validate_body_omits_*_when_none`).

---

### Task 1: Slice 1 — validate-phase candidate drain

**Files:**
- Create: `agent/validate_drain.py`
- Modify: `agent/orchestrator.py` (new block immediately before `_set_phase("report")` ~line 3014)
- Test: `agent/tests/test_validate_drain.py`

**Interfaces:**
- Consumes: `finding_gate.is_duplicate_finding(cand, confirmed) -> bool`; the orchestrator's `_validate_candidate(cand, *, sub, parent, in_scope, gate, provider, pick, think, elog, sd, strategist, identities, replay_send_fn) -> bool`.
- Produces: `validate_drain.drain(candidates, *, confirmed, validate_fn, is_dupe_fn, rank_fn, cap, on_event=None) -> dict` returning `{"validated": int, "promoted": int, "skipped_dupe": int, "capped": int}`. `validate_fn(cand) -> bool` (True = promoted); `rank_fn(list) -> list` (ranked copy, highest-value first); `cap: int`.
- Produces: `validate_drain.DRAIN_CAP = 20` and `validate_drain.rank_candidates(cands) -> list` (sort key: `impact_tier` rank desc, then `confidence` float desc, then original order — stable).

- [ ] **Step 1: Write failing tests** in `agent/tests/test_validate_drain.py`:
  - `test_drain_validates_ranked_until_cap`: 5 candidates, cap=3, `validate_fn` records call order → asserts exactly 3 called, in `rank_candidates` order, result `{"validated":3,"capped":2,...}`.
  - `test_drain_skips_confirmed_and_dupes`: one candidate flagged dupe by `is_dupe_fn` → not passed to `validate_fn`; `skipped_dupe==1`.
  - `test_drain_honors_cap`: 50 candidates, cap=DRAIN_CAP → `validated==DRAIN_CAP`.
  - `test_drain_counts_promotions`: `validate_fn` returns True twice → `promoted==2`.
  - `test_drain_fail_safe`: `validate_fn` raises on one candidate → drain continues, that one counted neither validated-fail nor crash (wrap per-candidate `try/except`).
  - `test_rank_candidates_order`: mixed `impact_tier`/`confidence` → asserts exact order.
- [ ] **Step 2: Run** `pytest agent/tests/test_validate_drain.py -v` — expect FAIL (module missing).
- [ ] **Step 3: Implement `agent/validate_drain.py`** — `rank_candidates`, `DRAIN_CAP`, `drain` as specified. `drain` iterates `rank_fn(candidates)`, skips dupes via `is_dupe_fn(cand, confirmed)`, stops at `cap` (remaining counted as `capped`), calls `validate_fn` in per-candidate `try/except`, tallies. `on_event(name, **kw)` called per outcome when provided.
- [ ] **Step 4: Run** the test file — expect PASS.
- [ ] **Step 5: Wire into orchestrator** — add a block gated on `"validate" in phases`, immediately before `_set_phase("report")`: for each non-variant subdomain, rebuild `_iv_ids`/`_iv_send_fn` (same as the hunt loop: `session_mod.list_sessions` + `replay_mod.build_send_fn`), then call `validate_drain.drain(sd.state.get("candidates", []), confirmed=apex.state.get("confirmed", []), validate_fn=lambda c: _validate_candidate(c, sub=sub, parent=None, in_scope=in_scope, gate=gate, provider=provider, pick=pick, think=think, elog=elog, sd=sd, strategist=strategist, identities=_iv_ids, replay_send_fn=_iv_send_fn), is_dupe_fn=is_duplicate_finding, rank_fn=validate_drain.rank_candidates, cap=validate_drain.DRAIN_CAP, on_event=...)`. Emit a `validate_drain` subsystem event with the result tallies. `sd.save()` after.
- [ ] **Step 6: Run full suite** (command in Global Constraints) — expect PASS.
- [ ] **Step 7: Commit** — `feat(validate): drain residual candidates through the 7-Q gate (zeroes unvalidated_candidates)`.

### Task 2: Slice 2 — deterministic read-burst race oracle

**Files:**
- Create: `agent/race_validation.py`
- Modify: `agent/orchestrator.py` (`_validate_candidate` — fire race_check + pass `race_evidence`; `_validate_body` — add race block)
- Test: `agent/tests/test_race_validation.py`, additions to `agent/tests/test_orchestrator.py`

**Interfaces:**
- Consumes: `replay.burst(instance, *, identity, scope_gate, send_fn, n=None, executor=None, confirm=False, ...) -> dict` (verdict keys: `mode, n, successes, expected_max, signal, confidence∈{"strong","none"}, why`); `vuln_catalog.normalize_vuln_class`.
- Produces: `race_validation.skip_reason(cand, *, send_fn) -> str | None` (reasons: `no_transport`, `not_race`, `no_url`, `non_idempotent`); `race_validation.race_check(cand, *, scope_gate, send_fn, executor=None) -> dict | None` returning `{"ran": True, "verdict": <burst dict>}` or None (skip/refused/error → fall back to pure-LLM validate). `_RACE_PHRASES` mirrors `impact_validation._AUTHZ_PHRASES` style.

- [ ] **Step 1: Write failing tests** in `agent/tests/test_race_validation.py`:
  - `test_skip_reason_not_race`: non-race class → `"not_race"`.
  - `test_skip_reason_non_idempotent`: race class + `method:"POST"` → `"non_idempotent"` (read-burst only; a mutating race is human-run per ROE).
  - `test_skip_reason_runs`: race class, GET, url present, send_fn set → None.
  - `test_race_check_signal`: inject `executor` so `successes > expected_max` → verdict `confidence=="strong"`, result `{"ran":True,...}`.
  - `test_race_check_no_signal`: successes ≤ expected_max → `confidence=="none"`, still `ran:True`.
  - `test_race_check_confirm_false`: assert the `replay.burst` call receives `confirm=False` (spy) — read-only guarantee.
  - `test_race_check_fail_safe`: `burst` raises → returns None.
- [ ] **Step 2: Run** `pytest agent/tests/test_race_validation.py -v` — expect FAIL.
- [ ] **Step 3: Implement `agent/race_validation.py`** — `_is_race` via `normalize_vuln_class` + `_RACE_PHRASES` (`"race"`, `"race-condition"`, `"anti-automation"`, `"anti automation"`, `"rate limit"`, `"rate-limit"`; confirm exact tokens against `vuln_catalog`). `skip_reason`: transport/class/url checks, and `non_idempotent` when method is not GET/HEAD. `race_check`: build a GET instance from `cand["url"]|endpoint` (mirror `impact_validation._build_instance`), call `replay.burst(instance, identity=None, scope_gate=scope_gate, send_fn=send_fn, executor=executor, confirm=False)`, wrap verdict. All in `try/except → None`.
- [ ] **Step 4: Run** the test file — expect PASS.
- [ ] **Step 5: Wire into `_validate_candidate`** — after the xss_probe block, same attributable-skip pattern: `_race_skip = race_validation.skip_reason(cand, send_fn=replay_send_fn)`; `elog.subsystem("race_validation", ..., ran=_race_skip is None, skipped=_race_skip or "")`; if None, `race_evidence = race_validation.race_check(cand, scope_gate=gate, send_fn=replay_send_fn)` and `elog.emit("race_check", ...)`. Pass `race_evidence=race_evidence` into `_validate_body(...)`.
- [ ] **Step 6: Extend `_validate_body`** — add param `race_evidence: dict | None = None`; when a dict, append block: `"\nDETERMINISTIC RACE BURST (read-only concurrency probe — ground truth):\n  {why}\n"` + "Confirm ONLY if this shows a genuine race window (confidence=strong); a no-signal or null burst is grounds to REJECT a race claim." Omit block when None.
  - Tests in `test_orchestrator.py`: `test_validate_body_includes_race_block_on_signal`, `test_validate_body_omits_race_when_none`.
- [ ] **Step 7: Run full suite** — expect PASS.
- [ ] **Step 8: Commit** — `feat(validate): wire read-only burst race oracle into the 7-Q gate`.

### Task 3: Slice 3 — context-aware XSS evidence + un-hedge gate

**Files:**
- Modify: `agent/xss_probe.py` (add `content_type`/`html_context` to verdict), `agent/orchestrator.py` (`_validate_body` XSS block)
- Test: additions to `agent/tests/test_xss_probe.py`, `agent/tests/test_orchestrator.py`

**Interfaces:**
- Produces: `xss_check` verdict gains `"content_type": str` and `"html_context": bool` (True iff the response Content-Type contains `text/html`). Existing keys (`ran, reflected, escaped, marker, probe_url`) unchanged.

- [ ] **Step 1: Write failing tests**:
  - `test_xss_check_html_context_true`: fake `send_fn` returns body echoing payload + headers `Content-Type: text/html` → verdict `reflected==True, html_context==True`.
  - `test_xss_check_json_not_html_context`: payload echoed but `Content-Type: application/json` → `reflected==True, html_context==False`.
  - `test_xss_check_content_type_absent`: no content-type header → `html_context==False` (conservative).
  - `test_validate_body_xss_confirm_on_html_reflection`: `_validate_body` with `xss_evidence={reflected:True, html_context:True, ...}` → block states it as a demonstrable reflected-XSS PoC and instructs CONFIRM (no execution-proof hedge).
  - `test_validate_body_xss_hedge_on_non_html`: `reflected:True, html_context:False` → block says reflected-unescaped but response is non-HTML; confirm ONLY with a shown HTML render sink (preserves api-only nuance, FP-safe).
  - `test_validate_body_xss_reject_on_escaped`: `escaped:True` → block instructs REJECT (unchanged).
- [ ] **Step 2: Run** `pytest agent/tests/test_xss_probe.py agent/tests/test_orchestrator.py -k xss -v` — expect FAIL.
- [ ] **Step 3: Implement** — in `xss_check`, read `rec.get("headers")` for Content-Type (case-insensitive), set `content_type`/`html_context`; keep the pure string-presence reflection check unchanged. (Confirm `replay.replay`'s record exposes response headers; if not available, add a minimal headers passthrough in `xss_probe`'s instance handling WITHOUT touching `replay.py` — if headers truly require a `replay.py` change, STOP and ping amaterasu-52 before editing outside scope.)
- [ ] **Step 4: Rewrite the `_validate_body` XSS block** — three explicit cases keyed on `reflected`/`html_context`/`escaped`: (a) reflected & html_context → "An inert context-breaking sequence `\"><xss-MARKER>` round-tripped UNESCAPED into a text/html response — a demonstrable reflected-XSS injection point. CONFIRM (reflected unescaped in an executable HTML context is the PoC bar)."; (b) reflected & not html_context → non-HTML hedge above; (c) escaped or absent → REJECT grounds (unchanged).
- [ ] **Step 5: Run** the xss tests — expect PASS.
- [ ] **Step 6: Run full suite** — expect PASS.
- [ ] **Step 7: Commit** — `feat(validate): context-aware XSS evidence; un-hedge gate for proven HTML reflection`.

### Task 4: Branch verification + self-review

- [ ] **Step 1:** Full suite green (command in Global Constraints); record the pass count.
- [ ] **Step 2:** `git log --oneline main..HEAD` — confirm 3 feature commits, each scoped to the allowed files (`git show --stat` spot-check: no out-of-scope file touched).
- [ ] **Step 3:** Self code-review via `superpowers:requesting-code-review`; address findings.
- [ ] **Step 4:** Report to amaterasu-52 at merge readiness (do NOT merge or run_eval without the coordination step in the spec).
