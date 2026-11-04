# Slice 0 — Battery/Oracle Preconditions Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the deterministic battery able to absorb a large per-host request corpus without collapsing it, judge it without manufacturing false positives, re-run on demand, and escalate what it confirms instead of suppressing it.

**Architecture:** All changes are inside the existing deterministic battery path (`agent/battery/*`) plus its orchestrator wiring (`agent/orchestrator.py`) and one new bounded multi-URL probe tool on the existing replay MCP server. No new phase, no new LLM call, no change to the scope gate, egress layer or the 7-Q gate. Every new function is pure or takes an injected `send_fn`, so `--mock` and the existing deterministic tests stay honest.

**Tech Stack:** Python 3, pytest (+ xdist), existing `amaterasu.agent.battery` package, FastMCP (`agent/mcp/replay_mcp_server.py`).

**Spec:** `docs/superpowers/specs/2026-10-23-deterministic-funnel-and-phase-control-design.md` (§ "Slice 0 — preconditions", items 1–6; § Acceptance items 1 and 5)

## Global Constraints

- Tests run from INSIDE the repo: `python3 -m pytest agent/battery/tests agent/tests` — `conftest.py` roots imports, no `PYTHONPATH` prefix.
- Every module is imported as `amaterasu.<sub>`; the repo dir itself is the package.
- Deterministic code only in this slice. No LLM call is added anywhere.
- All external deps stay injectable (`send_fn`, clock, template root) so `--mock` works and tests need no network. No test in this plan performs real I/O.
- No change to `agent/scope_gate.py`, the egress layer, ROE prefixing, or the post-PoC scope audit.
- The 7-Question Gate keeps sole ownership of promotion. Nothing here writes `confirmed`.
- Follow the surrounding file's comment density and naming; these are mature files with explanatory comments on non-obvious branches.
- New counters are emitted through the existing `elog.emit` / `elog.subsystem` event API into `targets/<apex>/events.jsonl`; no new telemetry system.

## Review Focus

Five conditions the spec implies that no task's happy path exercises; each has a test pinned to the task that owns the code.

1. **A corpus larger than the budget** — thousands of scenarios must be truncated by rank, never by arbitrary insertion order, and the drop must be counted (Task 2).
2. **A soft-404 / WAF block that echoes the injected param** — archive-sourced URLs are mostly dead; an error page reflecting the marker must not score as reflection (Task 3).
3. **An HTML-encoded reflection sitting next to real page markup** — surrounding `<div>` characters must not be read as a surviving breakout char (Task 4).
4. **A refresh on a host that already has a battery brief** — must re-run and replace, and must not duplicate leads on the surface (Task 5).
5. **A probe_many request list containing an out-of-scope or over-cap entry** — must be refused per-entry, fail-closed, without aborting the whole call (Task 7).

---

### Task 1: Scenario identity includes url, param and injection point

Today `agent/battery/assemble.py:93` dedups on
`(host, vuln_class, template_id, payload, tech_sig)`. The funnel's target classes
use literal payloads (`agent/battery/payloads.py:24` `sqli/error-quote` = `'`),
so N endpoints collapse to one scenario per class per host.

**Files:**
- Modify: `agent/battery/assemble.py:87-100`
- Test: `agent/battery/tests/test_assemble.py`

**Interfaces:**
- Consumes: `Scenario` (`agent/battery/executor.py:29`) — fields `url`, `param`, `inject_at`, `payload`, `template_id`, `vuln_class`, `tier`.
- Produces: `scenario_key(s: Scenario, *, host: str, tech_sig: str) -> tuple` in `agent/battery/assemble.py`, used by Task 2's ranking loop.

- [ ] **Step 1: Write the failing test**

```python
def test_same_template_different_urls_are_distinct_scenarios():
    # two endpoints, one literal-payload sqli template -> two scenarios, not one
    eps = [{"method": "GET", "path": "/a", "params": ["id"], "url": "https://h/a?id=1"},
           {"method": "GET", "path": "/b", "params": ["id"], "url": "https://h/b?id=1"}]
    out = assemble(host="https://h", fingerprint={}, endpoints=eps,
                   suspected=["sqli"], in_scope=["h"], forge_ctx=None)
    urls = {(s.url, s.param) for s in out if s.vuln_class == "sqli"}
    assert len(urls) >= 2


def test_scenario_key_separates_param_and_inject_at():
    a = _scn(url="https://h/a", param="id", inject_at="param")
    b = _scn(url="https://h/a", param="q", inject_at="param")
    c = _scn(url="https://h/a", param="id", inject_at="header")
    keys = {scenario_key(s, host="https://h", tech_sig="x") for s in (a, b, c)}
    assert len(keys) == 3
```

`_scn` is a local helper building a `Scenario` with a literal payload; follow the
existing fixture style in this test file.

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/battery/tests/test_assemble.py -v -k "distinct_scenarios or separates_param"`
Expected: FAIL — `scenario_key` not defined; the first test collapses to 1 url.

- [ ] **Step 3: Implement `scenario_key(s: Scenario, *, host: str, tech_sig: str) -> tuple` in `agent/battery/assemble.py` and use it in the dedup loop**

Key members: host, normalized vuln_class, template_id, url, param or `""`,
inject_at, payload, tech_sig. Keep the existing strong-tier-first ordering.

- [ ] **Step 4: Run the battery suite to verify it passes and nothing regressed**

Run: `python3 -m pytest agent/battery/tests -v`
Expected: PASS (all)

- [ ] **Step 5: Commit**

```bash
git add agent/battery/assemble.py agent/battery/tests/test_assemble.py
git commit -m "fix(battery): scenario identity includes url/param/inject_at"
```

---

### Task 2: Per-host scenario budget with explicit ranking

With Task 1 the scenario count scales with the corpus, so `cap: int = 24`
(`agent/battery/assemble.py:50`) now truncates by insertion order. Replace with a
configured budget and a ranking function, and count what was dropped.

**Files:**
- Modify: `agent/battery/assemble.py:47-100`
- Modify: `agent/config.py` (add constants near the other battery/payload caps)
- Modify: `agent/orchestrator.py:1335` (`_run_battery`), `:975` (`_battery_phase`) — replace the `cap: int = 24` defaults with the config budget
- Test: `agent/battery/tests/test_assemble.py`

**Interfaces:**
- Consumes: `scenario_key` (Task 1).
- Produces: `rank_scenarios(scenarios: list[Scenario], *, host_tech: dict) -> list[Scenario]` and `assemble(..., budget: int | None = None) -> list[Scenario]`; `assemble` keeps `cap` as a deprecated alias for `budget`. `BATTERY_SCENARIO_BUDGET: int` and `BATTERY_SCENARIO_BUDGET_FORGE: int` in `agent/config.py`.

Spec values: budget is **per host**; ranking is class tier × endpoint value × param-name signal; the unbucketed/low-signal tail is **sampled, never dropped wholesale**.

- [ ] **Step 1: Write the failing test**

```python
def test_budget_truncates_by_rank_not_insertion_order():
    # 200 weak scenarios then 1 strong-tier one, budget 10 -> strong survives
    out = assemble(host="https://h", fingerprint={}, endpoints=_many_eps(200),
                   suspected=["sqli"], in_scope=["h"], forge_ctx=None, budget=10)
    assert len(out) == 10
    assert any(s.tier == "strong" for s in out)


def test_low_signal_tail_is_sampled_not_erased():
    out = assemble(host="https://h", fingerprint={}, endpoints=_many_eps(200),
                   suspected=["sqli"], in_scope=["h"], forge_ctx=None, budget=40)
    assert len({s.url for s in out}) > 1  # not all budget spent on one endpoint


def test_budget_default_comes_from_config():
    from amaterasu.agent import config
    out = assemble(host="https://h", fingerprint={}, endpoints=_many_eps(5000),
                   suspected=["sqli"], in_scope=["h"], forge_ctx=None)
    assert len(out) <= config.BATTERY_SCENARIO_BUDGET
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/battery/tests/test_assemble.py -v -k budget`
Expected: FAIL — `budget` kwarg unknown / `BATTERY_SCENARIO_BUDGET` missing.

- [ ] **Step 3: Add `BATTERY_SCENARIO_BUDGET = 400` and `BATTERY_SCENARIO_BUDGET_FORGE = 24` to `agent/config.py`**

Comment why: 400 is the per-host seed-only budget that keeps a real corpus
meaningful while bounding traffic under the run's rate ceiling; the forge path
keeps the old 24 because each forged scenario costs LLM budget.

- [ ] **Step 4: Implement `rank_scenarios(scenarios, *, host_tech) -> list[Scenario]` in `agent/battery/assemble.py`**

Sort key, highest first: template tier (`strong` before `weak`), then endpoint
value (a scenario whose url carries ≥1 param above one that does not), then
param-name signal (param appears in the id/injection-prone name sets already used
by `endpoint_matrix` / `authz_leads`), then a stable tiebreak on
`(url, param, template_id)` so the function is deterministic. Round-robin the
result by url before truncation so one endpoint cannot consume the whole budget —
that is what keeps the low-signal tail sampled.

- [ ] **Step 5: Thread `budget` through `assemble`, `_run_battery` and `_battery_phase`**

`assemble(..., budget: int | None = None, cap: int = 24)`: `budget` wins when
given, else `cap` when a caller passed it explicitly, else
`config.BATTERY_SCENARIO_BUDGET` (`..._FORGE` when `forge_ctx` is not None). In
`agent/orchestrator.py` replace the two `cap: int = 24` parameter defaults with
`budget: int | None = None` and pass it down.

- [ ] **Step 6: Run tests**

Run: `python3 -m pytest agent/battery/tests agent/tests/test_battery_phase.py -v`
Expected: PASS

- [ ] **Step 7: Commit**

```bash
git add agent/battery/assemble.py agent/config.py agent/orchestrator.py agent/battery/tests/test_assemble.py
git commit -m "feat(battery): per-host scenario budget with explicit ranking"
```

---

### Task 3: Oracle refuses to judge a not-found / WAF-block response

Archive-sourced corpora are mostly dead URLs whose error pages echo the injected
param. Reflection and error oracles must not score on them.

**Files:**
- Modify: `agent/battery/oracle.py` (`evaluate`, `agent/battery/oracle.py:232`)
- Test: `agent/battery/tests/test_oracle.py`

**Interfaces:**
- Consumes: `evidence.is_waf_block_response(text) -> bool` (`agent/evidence.py:51`).
- Produces: `response_is_judgeable(resp: dict | None) -> tuple[bool, str]` in `agent/battery/oracle.py`; `OracleResult.evidence["why"]` carries `not-judgeable:<reason>` when it refuses.

- [ ] **Step 1: Write the failing test**

```python
def test_marker_echoed_by_404_is_not_a_reflection():
    resp = {"status": 404, "body": "<h1>Not Found</h1> /x?q=MARK123"}
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 404, "body": "<h1>Not Found</h1>"},
                 responses=[resp], marker="MARK123")
    assert r.hit is False
    assert "not-judgeable" in r.evidence["why"]


def test_marker_echoed_by_waf_block_is_not_a_reflection():
    resp = {"status": 403, "body": "Attention Required! Cloudflare Ray ID MARK123"}
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 200, "body": "ok"},
                 responses=[resp], marker="MARK123")
    assert r.hit is False


def test_judgeable_200_still_scores():
    resp = {"status": 200, "body": "<script>var a='MARK123'</script>"}
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 200, "body": "<script></script>"},
                 responses=[resp], marker="MARK123")
    assert r.hit is True and r.tier == "strong"


def test_soft_404_body_signature_is_not_judgeable():
    resp = {"status": 200, "body": "<title>Page not found</title> MARK123"}
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 200, "body": "<title>Page not found</title>"},
                 responses=[resp], marker="MARK123")
    assert r.hit is False
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/battery/tests/test_oracle.py -v -k "judgeable or 404 or waf_block"`
Expected: FAIL — the 404/WAF bodies currently score as reflections.

- [ ] **Step 3: Implement `response_is_judgeable(resp) -> tuple[bool, str]` in `agent/battery/oracle.py`**

Not judgeable when: status in `{404, 410}`; status in `{401, 403, 405, 429}` or
≥500 **and** the body carries no application content beyond a block/error
signature; `evidence.is_waf_block_response(body)` is true; or the body matches a
soft-404 title/heading signature (module-level compiled pattern alongside
`_SQL_ERRORS`, covering "not found", "page not found", "404", "access denied").
Return `(True, "")` otherwise.

- [ ] **Step 4: Gate `evaluate` on it**

In `evaluate`, before dispatch: if any of `responses` is not judgeable, return
`OracleResult(False, "none", otype, {"why": f"not-judgeable:{reason}"})`. The
`time` oracle is exempt (a blocked response still carries real latency) — exempt
it explicitly with a comment, not silently.

- [ ] **Step 5: Run tests**

Run: `python3 -m pytest agent/battery/tests -v`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add agent/battery/oracle.py agent/battery/tests/test_oracle.py
git commit -m "fix(battery): oracle refuses not-found/WAF-block responses"
```

---

### Task 4: Reflection breakout requires a surviving injected char

`_reflection` (`agent/battery/oracle.py:99-119`) scores `strong` when a `<` or `>`
appears in a ±2 window around the marker. Surrounding page markup satisfies that,
so an HTML-encoded (harmless) reflection inside real markup scores strong. The
window must prove an **injected** dangerous char survived unencoded.

**Files:**
- Modify: `agent/battery/oracle.py:99-119` (`_reflection`), `:232` (`evaluate` signature)
- Modify: `agent/battery/executor.py` (pass the sent payload into `evaluate`)
- Test: `agent/battery/tests/test_oracle.py`

**Interfaces:**
- Produces: `evaluate(spec, *, baseline, responses, marker, payload: str = "", collaborator=None)`. `agent/battery/executor.py` passes `payload=<the injected payload string>`; existing callers that omit `payload` keep today's behavior minus the window heuristic (see Step 3).

- [ ] **Step 1: Write the failing test**

```python
def test_encoded_reflection_next_to_page_markup_is_weak():
    body = "<div>&lt;/x MARK123&gt;</div>"
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 200, "body": "<div></div>"},
                 responses=[{"status": 200, "body": body}], marker="MARK123",
                 payload="'\"></xMARK123>")
    assert r.hit is True and r.tier == "weak"
    assert r.evidence["context"] == "inert"


def test_unencoded_breakout_is_strong():
    body = "<div></xMARK123></div>"
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 200, "body": "<div></div>"},
                 responses=[{"status": 200, "body": body}], marker="MARK123",
                 payload="'\"></xMARK123>")
    assert r.hit is True and r.tier == "strong"


def test_executable_context_still_strong_without_payload_arg():
    body = "<script>var a='MARK123'</script>"
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 200, "body": "<script></script>"},
                 responses=[{"status": 200, "body": body}], marker="MARK123")
    assert r.tier == "strong"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/battery/tests/test_oracle.py -v -k "encoded_reflection or unencoded_breakout"`
Expected: FAIL — the encoded case scores `strong` with context `tag-breakout`.

- [ ] **Step 3: Rework `_reflection`'s breakout branch**

Keep the executable-context (`_script_spans`) branch exactly as is — it is sound
and does not depend on the payload. Replace the window heuristic: a breakout
counts only when a dangerous char that the **payload actually contained** appears
unencoded in the window immediately adjoining the marker. With no `payload`
argument, no breakout can be claimed; the result is `weak`/`inert` unless the
executable branch fires. Record `survived_chars` as the intersection of payload
chars and unencoded window chars.

- [ ] **Step 4: Pass the payload from the executor**

In `agent/battery/executor.py`, where `oracle.evaluate` is called per scenario,
pass the payload string that was injected for that send.

- [ ] **Step 5: Run tests**

Run: `python3 -m pytest agent/battery/tests agent/tests -v`
Expected: PASS. Any existing seed-XSS test asserting `strong` on an encoded
reflection is itself the bug — update it and note why in the commit body.

- [ ] **Step 6: Commit**

```bash
git add agent/battery/oracle.py agent/battery/executor.py agent/battery/tests/test_oracle.py
git commit -m "fix(battery): reflection strong-tier requires surviving injected char"
```

---

### Task 5: Battery can be re-run on demand

`_battery_phase` skips any host with an existing brief
(`agent/orchestrator.py:1365`), so the spec's manual-refresh and auto-refresh goals
would be no-ops.

**Files:**
- Modify: `agent/orchestrator.py:1360-1385` (`_battery_phase`)
- Test: `agent/tests/test_battery_phase.py`

**Interfaces:**
- Produces: `_battery_phase(apex, *, in_scope, send_fn, elog=None, budget=None, refresh: bool = False) -> int`. Later plans (run control) pass `refresh=True`.

- [ ] **Step 1: Write the failing test**

```python
def test_battery_phase_skips_battered_host_by_default():
    # host already has a brief -> 0 runs
    assert _battery_phase(apex, in_scope=["h"], send_fn=fake_send) == 0


def test_battery_phase_refresh_reruns_and_replaces_brief():
    n = _battery_phase(apex, in_scope=["h"], send_fn=fake_send, refresh=True)
    assert n == 1
    brief = apex.subdomain("h").state["battery"]
    assert brief["results"]  # replaced, not appended


def test_refresh_does_not_duplicate_surface_leads():
    _battery_phase(apex, in_scope=["h"], send_fn=fake_send, refresh=True)
    before = len(apex.subdomain("h").state.get("surface", []))
    _battery_phase(apex, in_scope=["h"], send_fn=fake_send, refresh=True)
    assert len(apex.subdomain("h").state.get("surface", [])) == before
```

Build `apex` with the existing orchestrator test fixtures; `fake_send` returns a
fixed judgeable 200.

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_battery_phase.py -v -k battery_phase`
Expected: FAIL — `refresh` kwarg unknown.

- [ ] **Step 3: Add `refresh: bool = False` to `_battery_phase` and gate the skip on it**

Skip a battered host only when `not refresh`; on refresh, re-run and let
`sd.set_battery(brief)` replace the brief wholesale. De-duplication of promoted
leads is already handled by `add_surface`'s `(url, param, vuln_class)` dedup
(`_battery_signals_to_surface`, `agent/orchestrator.py:1391`) — assert it rather
than adding a second dedup.

- [ ] **Step 4: Run tests**

Run: `python3 -m pytest agent/tests/test_battery_phase.py agent/battery/tests -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_battery_phase.py
git commit -m "feat(battery): refresh flag re-runs an already-battered host"
```

---

### Task 6: A battery-confirmed class escalates instead of suppressing the hunt

`_battery_capped_skip` (`agent/orchestrator.py:1415`, consumed at `:3530`) drops
the LLM hunt for any class the battery confirmed. The battery confirms a
low-severity fact; the LLM is what turns it into impact (XSS → session theft/ATO,
open redirect → OAuth token leak, info-disclosure → credential → authed surface).
Only identical re-proof should be suppressed.

**Files:**
- Modify: `agent/orchestrator.py:1415-1419` (replace `_battery_capped_skip`), `:3530` (call site), and `_hunt_body` (`agent/orchestrator.py:869`)
- Test: `agent/tests/test_battery_bridge.py`

**Interfaces:**
- Produces: `_battery_escalation(lead_class: str, capped: set, brief: dict) -> dict | None` in `agent/orchestrator.py` — returns the battery evidence block for an escalation lead, or `None` when the class was not confirmed. `_battery_capped_skip` is removed.
- The hunt item dict gains `escalate: bool` and `battery_evidence: dict`.

- [ ] **Step 1: Write the failing test**

```python
def test_confirmed_class_lead_is_hunted_as_escalation_not_skipped():
    item = _hunt_item(vuln_class="xss")
    ev = _battery_escalation("xss", {"xss"}, brief_with_strong_xss)
    assert ev is not None and ev["otype"]
    # the lead is NOT marked tested/skipped
    assert not skipped_leads


def test_unconfirmed_class_gets_no_escalation_block():
    assert _battery_escalation("sqli", {"xss"}, brief_with_strong_xss) is None


def test_hunt_body_carries_escalation_instruction():
    body = _hunt_body(item={"escalate": True, "battery_evidence": {"otype": "reflection"},
                            "vuln_class": "xss", "url": "https://h/a"}, **minimal_kw)
    assert "escalat" in body.lower()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_battery_bridge.py -v -k escalation`
Expected: FAIL — `_battery_escalation` not defined.

- [ ] **Step 3: Implement `_battery_escalation` and switch the call site**

At `agent/orchestrator.py:3530`, stop skipping and stop calling
`sd.mark_tested(key)`. Instead, when `_battery_escalation` returns a block, set
`item["escalate"] = True` and `item["battery_evidence"] = block`, and emit the
existing event with `reason="battery_escalation"` in place of
`"battery_confirmed"`. Identical re-proof is still prevented by the existing
`sd.is_tested(key)` check above it.

- [ ] **Step 4: Add the escalation block to the hunt prompt**

In `_hunt_body`, when `item.get("escalate")`, inject a short block stating the
class is already deterministically confirmed on this host with the given oracle
evidence, and that the hunt's job is to chain it to demonstrable impact — not to
re-prove it.

- [ ] **Step 5: Run tests**

Run: `python3 -m pytest agent/tests -v`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_battery_bridge.py
git commit -m "feat(hunt): battery-confirmed class becomes an escalation lead"
```

---

### Task 7: Bounded read-only multi-URL probe primitive on the replay MCP server

The measured waste is 5,137 single `mcp__burp__send_http1_request` calls in one
run: the hunter has no way to send a request set in one call. `agent/replay.py`
already owns the scope-gated, egress-routed in-process send used by `burst`
(`agent/replay.py:119`), and `agent/mcp/replay_mcp_server.py` already exposes
`replay` and `replay_race`. Add `probe_many` beside them. NOTE: `replay.sweep()` already exists (the cross-account authz sweep called from the auth_hunt phase) — do not touch it, and do not reuse the name.

**Files:**
- Modify: `agent/replay.py` (add `probe_many`)
- Modify: `agent/mcp/replay_mcp_server.py` (add `_probe_many` + the `@mcp.tool()` wrapper, following the existing `_replay_race` pair at `:78` / `:117`)
- Modify: `agent/config.py` (add the cap)
- Test: `agent/tests/test_replay.py`, `agent/tests/test_replay_mcp_registration.py`

**Interfaces:**
- Produces: `probe_many(requests: list[dict], *, scope_gate, send_fn, cap: int | None = None) -> list[dict]` in `agent/replay.py`. Each input dict: `{"url", "method", "headers", "body"}`. Each output dict: `{"url", "status", "len", "elapsed_ms", "refused": str | None}` — **no response bodies**, so one probe_many call cannot flood the hunt's context. `PROBE_MANY_MAX_REQUESTS: int = 50` in `agent/config.py`.
- Read-only by construction: methods are restricted to `GET`/`HEAD`/`OPTIONS`; anything else is refused per-entry.

- [ ] **Step 1: Write the failing test**

```python
def test_probe_many_returns_one_row_per_request_without_bodies():
    rows = probe_many([{"url": "https://h/a"}, {"url": "https://h/b"}],
                 scope_gate=allow_h, send_fn=fake_send)
    assert len(rows) == 2
    assert all("body" not in r for r in rows)


def test_probe_many_refuses_out_of_scope_entry_without_aborting():
    rows = probe_many([{"url": "https://h/a"}, {"url": "https://evil/b"}],
                 scope_gate=allow_h, send_fn=fake_send)
    assert rows[0]["refused"] is None
    assert "scope" in rows[1]["refused"]


def test_probe_many_refuses_write_method_per_entry():
    rows = probe_many([{"url": "https://h/a", "method": "POST"}],
                 scope_gate=allow_h, send_fn=fake_send)
    assert "method" in rows[0]["refused"]


def test_probe_many_truncates_at_cap():
    rows = probe_many([{"url": f"https://h/{i}"} for i in range(500)],
                 scope_gate=allow_h, send_fn=fake_send)
    assert len(rows) == config.PROBE_MANY_MAX_REQUESTS
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_replay.py -v -k probe_many`
Expected: FAIL — `probe_many` not defined.

- [ ] **Step 3: Implement `probe_many` in `agent/replay.py`**

Reuse the same scope-gate + `send_fn` path `burst` uses. Per entry: gate the
method, gate the destination through `scope_gate` (fail-closed — an unparseable
url is refused), send, record the row. A refused entry yields a row with
`refused` set and no send. Truncate the input at the cap.

- [ ] **Step 4: Expose it as an MCP tool**

Add `_probe_many(...)` plus its `@mcp.tool()` wrapper in
`agent/mcp/replay_mcp_server.py`, mirroring the `_replay_race` / wrapper pair.
Description must say: bounded, read-only, status/length/timing only, for
confirming or ruling out a lead across many URLs in one call.

- [ ] **Step 5: Run tests**

Run: `python3 -m pytest agent/tests -v -k "probe_many or replay"`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add agent/replay.py agent/mcp/replay_mcp_server.py agent/config.py agent/tests
git commit -m "feat(replay): bounded read-only probe_many primitive exposed over MCP"
```

---

### Task 8: Battery stage telemetry

Spec Acceptance items 1 and 5: counters must show the stage ran and what it did,
and a degraded skip must be loud.

**Files:**
- Modify: `agent/orchestrator.py:1360-1385` (`_battery_phase` emission block)
- Modify: `agent/battery/assemble.py` (return the drop count alongside the scenarios, or expose it via a module-level stats dataclass — implementer's call, but it must be a value `_run_battery` can read, not a log line)
- Test: `agent/tests/test_battery_telemetry.py`

**Interfaces:**
- Consumes: `elog.emit` / `elog.subsystem`.
- Produces: the `battery` subsystem event gains `scenarios_assembled`, `scenarios_dropped_over_budget`, `budget`, `not_judgeable` (count of oracle refusals from Task 3), and `escalations` (count from Task 6). A host skipped for any reason emits `battery_skipped` with a `reason`.

- [ ] **Step 1: Write the failing test**

```python
def test_battery_subsystem_event_carries_budget_counters():
    _battery_phase(apex, in_scope=["h"], send_fn=fake_send, elog=spy)
    ev = spy.subsystem_calls[-1]
    assert {"scenarios_assembled", "scenarios_dropped_over_budget", "budget",
            "not_judgeable"} <= set(ev.kwargs)


def test_skipped_host_emits_loud_reason():
    _battery_phase(apex_with_brief, in_scope=["h"], send_fn=fake_send, elog=spy)
    assert any(c.name == "battery_skipped" and c.detail["reason"] for c in spy.calls)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_battery_telemetry.py -v -k "battery_subsystem or skipped_host"`
Expected: FAIL — counters absent, no `battery_skipped` event.

- [ ] **Step 3: Surface the counts from assemble and the oracle, and emit them**

Thread the over-budget drop count out of `assemble`, the `not-judgeable` refusal
count out of the executor's results, and the escalation count out of the bridge;
add them to the existing `elog.subsystem("battery", ...)` call. Emit
`battery_skipped` with a `reason` wherever the phase currently `continue`s
without running (existing brief, exception).

- [ ] **Step 4: Run the full suite**

Run: `python3 -m pytest agent/tests agent/battery/tests -v`
Expected: PASS

- [ ] **Step 5: Verify end to end offline**

Run: `python3 -m amaterasu.agent.battery localhost --scope <a local scope dir> --mock`
(from the PARENT dir). Expected: completes, and the emitted battery event carries
the new counters.

- [ ] **Step 6: Commit**

```bash
git add agent/orchestrator.py agent/battery/assemble.py agent/tests/test_battery_telemetry.py
git commit -m "feat(battery): budget/judgeability/escalation telemetry"
```

---

## Not in this plan

Deliberately deferred to the sibling plans named in the spec, so this one ships
on its own:

- The recon funnel itself (harvest, liveness pass, request corpus, GF bucketing,
  shodan, nuclei DAST, rate ceiling) — plan 2. This plan only makes the battery
  able to absorb a corpus; nothing here produces one.
- Lead tiers, cold-hunt floor, dark-class CI gate — plan 3.
- Phase-level run control, TUI launcher, freshness UI, resource leases — plan 4.
  Task 5 only adds the `refresh` parameter those will call.

---

## Stage 5 — Correction round (2026-10-31)

Closes the Stage-4 bug-bounty-hunter + pentester reviews of the four-branch
convergence. See `docs/superpowers/plans/2026-10-31-stage5-correction-round.md`
(rulings D1-D4, global constraints) for the authoritative scope.

### Fixed (mutation-proven: reverted, confirmed red, restored)

- **F1 (P0, fabricated evidence)** — `oracle._executable_context` granted
  `strong` for any marker inside ANY `<script>` span (incl. non-executable
  JSON-LD) with no check the quote survived, and `_positional_breakout`'s
  ±2-isolated-offset window could only ever see `>` for two of the three
  shipped XSS payloads. Fixed: a backslash-escape-aware quote-state scanner
  (`_in_unclosed_js_string`) now requires the marker to have escaped its
  surrounding string literal before the executable branch counts as proof;
  `_positional_breakout` now requires the payload's CONTIGUOUS neighborhood
  (sized to its nearest `<`) to reproduce verbatim, with `<` — never a bare
  `>` — among the survived chars.
- **F2 (P0, real finding refused)** — the judgeability gate's old exemption
  covered only the executable branch, so a genuine surviving tag-breakout on
  a 404/410 page, a "... not found"/"access denied" heading, or a sparse
  boilerplate-stripped body was refused before `_reflection` ever ran. Fixed:
  `evaluate()` computes the reflection verdict FIRST and bypasses the gate
  for any `strong` result, not just the executable one.
- **F3 (P0, pre-existing)** — `evidence.is_waf_block_response` matched a bare
  vendor name (e.g. "cloudflare"), which CF auto-injects into ordinary origin
  HTML (analytics beacon, email-decode script) — erasing the origin's own
  real 403/404/5xx page. Fixed: vendor-agnostic block phrases stay
  bare-matchable; a bare vendor/CDN name now requires a co-occurring
  block-specific phrase.
- **D4 (High, ROE)** — `replay.probe_many` was reachable from the hunt loop
  with only a per-call jitter (never a real rate gate, no per-run budget).
  The real cross-cutting `Pacer` lives on the sibling `corpus` branch and is
  not importable from here, so this adds the fallback the task's
  instructions call for: an injectable local seam —
  `ProcessMinIntervalPacer` (real process-wide minimum spacing, consulted
  before every send including the first) and `RunBudget` (thread-safe
  per-run call budget) — wired into `replay_mcp_server.py` as one
  module-level instance of each (one server process = one run). `corpus`
  can swap both for the real Pacer at rebase time via the same
  `.acquire()`/`.take()` shape; no other call-site change needed.
- **F4 (P1)** — `_battery_phase(refresh=True)` had no production caller, so
  a resume could never re-batter an already-battered host. Wired an explicit
  `--battery-refresh on` CLI flag through `run()` -> `RunState` ->
  `_phase_battery` -> `_battery_phase(refresh=...)`. Default off keeps R3's
  zero-cost-resume behavior unchanged.
- **F5 (P1)** — T6's one-escalation-per-(host,class) cap bounded
  ESCALATIONS, not HUNTS: leads 2..N of an already-escalated class fell
  through into a full, unbriefed LLM hunt (no `battery_evidence`), where
  `main`'s `_battery_capped_skip` skipped every lead of a confirmed class.
  Fixed: a lead whose class is already in `_escalated_classes` is now
  skipped (`lead_skipped`, reason `battery_escalated_class`) and
  `mark_tested` — but only for leads AFTER the first, since the first
  lead's escalation (chaining a confirmed fact to real impact) is strictly
  better than `main`'s blanket skip and must keep running.

### Battery-budget claim — verified, no code change

review-hunter.md credited "roughly half the total impact lift" to the
per-host battery scenario count going 24 (`main`'s old
`_run_battery(cap: int = 24)` default) -> 100
(`config.BATTERY_SCENARIO_BUDGET`, this branch's T3). Verified against the
code: the only production call site (`_run_battery`) always passes
`forge_ctx=None`, so `_effective_budget` always resolves
`config.BATTERY_SCENARIO_BUDGET` (100) — `BATTERY_SCENARIO_BUDGET_FORGE`
(24, deliberately held at the OLD cap) never binds today, because nothing
wires `forge_ctx` into the production battery path. The claim holds as
stated: the effective per-host scenario count really did go 24 -> 100, a
genuine 4.2x increase on the EXISTING mined surface, already shipped by T3
before this round started. Per ruling K2 this is a fact-check, not
license to raise anything further — pinned by
`test_battery_budget_claim_main_24_vs_branch_100_scenarios_per_host` in
`agent/tests/test_battery_telemetry.py`; `BATTERY_SCENARIO_BUDGET` (100,
== `executor.DEFAULT_MAX_SCENARIOS`) stays a ceiling, not a floor.

### Deferred (per D1: everything except P0/High and the evidence-path P1s)

Not touched this round — scoped to `agent/battery/*`/`agent/replay.py`/
`agent/config.py` findings only (the rest of review-hunter.md's P2/P3 set
belongs to `corpus`/`tuihome`/`mcproot`, not this branch):

- **A3 (P1, oracle)** — `response_is_judgeable`'s `404-empty` boilerplate
  length test strips tags before measuring, so a sparse 404 whose ONLY real
  content is the injected breakout tag can still read as empty. In
  practice this is subsumed by F2's fix for any `strong` reflection (which
  now bypasses the gate entirely before this check runs), so the residual
  exposure is narrow: a `weak` reflection (no payload supplied, so no
  breakout provable) on a genuinely sparse 404. Left as-is — fixing it
  would mean skipping the length test whenever the marker is merely
  *present*, which reopens the exact false-strong-from-presence-alone shape
  F1 just closed for the executable branch. Needs its own careful design,
  not a quick follow-on to this round.
- **F17/F18 (P2, mcproot-scoped)**, **F6/F7/F8/F9/F10 (P2, corpus-scoped)**,
  **F13/F14/F15/F16/F19 (P1/P2, tuihome/mcproot-scoped)**, **F20/F21/F22
  (P3, tuihome-scoped)** — none of these touch `agent/battery/*`,
  `agent/replay.py` or `agent/config.py`; they belong to the sibling
  branches named in each finding and are listed here only so the deferred
  set is not silently dropped, per D1.
