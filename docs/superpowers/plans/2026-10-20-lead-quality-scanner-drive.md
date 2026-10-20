# Lead-quality: param-discovery + scanner-drive Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Serve real `?param=` injection leads (arjun on param-less endpoints, re-matrixed) and deterministically drive dalfox/xsstrike on reflective leads that reach surface but yield no candidate — as scope-audited evidence into the 7-Q gate.

**Architecture:** Two deterministic, injectable-dep modules landed as a chain B→A. Fix B is a recon-path surface-builder (select param-less endpoints → arjun → re-matrix discovered params into xss/sqli leads). Fix A is a post-hunt module that, for an eligible reflective lead, runs the read-only XSS scanner via the scope-gated `runner_fn` and synthesizes a never-auto-confirmed candidate. No new LLM phase.

**Tech Stack:** Python 3, pytest, existing `recon_dispatch`/`endpoint_matrix`/`scope_gate`/`runner_fn`/`elog` machinery.

**Spec:** `docs/superpowers/specs/2026-10-20-lead-quality-scanner-drive-design.md`

## Global Constraints

- Package rooting: every import `amaterasu.<sub>`; tests run from inside the repo (`conftest.py` roots imports). No hardcoded parent path.
- All external deps injectable (`runner_fn`, `scope_gate`/`gate`, `policy_gate`, `try_reserve`) — `--mock` and tests stay network-free.
- No tool leaves the arsenal `EXPOSED` allowlist; no `aggressive:true`/write/flood tool auto-driven. sqli/nosqli NOT in the default scanner-drive set.
- Scope gate is fail-closed, enforced pre-dispatch on the exact target URL AND post-PoC; 7-Q gate owns promote (scanner output is EVIDENCE only, `confirmed:false`).
- Full suite stays green: `python3 -m pytest {agent,arsenal,rag,plugin}/tests`.
- Both features default-ON with an off-switch (`--param-discovery off`, `--scanner-drive off`).

## Review Focus

- **Out-of-scope target URL** reaches arjun or dalfox → must be blocked fail-closed, tool never runs (Task 1 scope test; Task 3 `drive` out-of-scope test).
- **Tool returns empty / nonzero / garbage output** → builder returns `[]`, `drive` returns `None`, no crash (Task 1 arjun-empty test; Task 3 parser clean/error test).
- **Budget exhausted under concurrency** → `try_reserve()` returns False atomically, no tool run, no double-spend (Task 4 lock test).
- **dalfox reports HTML/attribute-encoded reflection (correct output encoding, not XSS)** → parser emits NO evidence (Task 3 parser downgrade test).
- **Endpoint already parameterized or static** → not selected for arjun, no wasted run (Task 1 selection test).

---

### Task 1: Param-discovery surface builder (Fix B core)

**Files:**
- Modify: `agent/recon_dispatch.py` (add `select_paramless_endpoints`, `build_param_surface`)
- Modify: `agent/config.py` (add `PARAM_DISCOVERY_ENDPOINT_CAP = 20`, `PARAM_DISCOVERY_HOST_CAP = 25`)
- Test: `agent/tests/test_param_discovery_surface.py`

**Interfaces:**
- Consumes: `endpoint_matrix.url_to_endpoint`, `endpoint_matrix.endpoint_vuln_classes`, existing arjun-run+parse helper in `recon_dispatch` (reuse the parse used by `dispatch_param_discovery_stages`), `scope_gate` (`gate`), `runner_fn(tool, target) -> ToolResult`.
- Produces:
  - `select_paramless_endpoints(surface: list[dict], *, root_url: str, cap: int) -> list[str]` — URLs of endpoints with no params (sensitive/high-value first via `endpoint_matrix.is_sensitive`), host root appended as baseline, deduped, capped at `cap`. Static resources excluded.
  - `build_param_surface(endpoints: list[str], *, gate, runner_fn) -> list[dict]` — per in-scope endpoint URL: run arjun, parse discovered params; for each param build `f"{url}?{param}=FUZZ"`, call `url_to_endpoint` → `endpoint_vuln_classes`, emit each `(cls, param, tier, rank)` as a surface lead dict `{"vuln_class","param","url","tier","case":"param-discovery"}`. Out-of-scope URL skipped (gate), no runner call. Empty/garbage arjun → contributes nothing.

- [ ] **Step 1: Write failing tests**

```python
def test_select_skips_parameterized_and_static():
    surface = [{"url":"http://h/api/x","params":[]},
               {"url":"http://h/s?q=1","params":["q"]},
               {"url":"http://h/main.js","params":[]}]
    out = select_paramless_endpoints(surface, root_url="http://h/", cap=10)
    assert "http://h/api/x" in out and "http://h/" in out
    assert "http://h/s?q=1" not in out and "http://h/main.js" not in out

def test_select_respects_cap():
    surface=[{"url":f"http://h/e{i}","params":[]} for i in range(50)]
    assert len(select_paramless_endpoints(surface, root_url="http://h/", cap=20)) <= 20

def test_build_rematrixes_discovered_param_into_xss_sqli():
    runs=[]
    def fake_runner(tool, target):
        runs.append((tool,target))
        return type("R",(),{"ok":True,"stdout":"q\nsearch","returncode":0})()
    gate=lambda u: True
    out=build_param_surface(["http://h/api/x"], gate=gate, runner_fn=fake_runner)
    classes={(d["vuln_class"],d["param"]) for d in out}
    assert ("xss","q") in classes and ("sqli","q") in classes

def test_build_out_of_scope_url_never_runs_tool():
    runs=[]
    def fake_runner(t,u): runs.append(u); return type("R",(),{"ok":True,"stdout":"q"})()
    out=build_param_surface(["http://evil/x"], gate=lambda u: False, runner_fn=fake_runner)
    assert out==[] and runs==[]

def test_build_empty_arjun_output_contributes_nothing():
    out=build_param_surface(["http://h/api/x"], gate=lambda u: True,
                            runner_fn=lambda t,u: type("R",(),{"ok":True,"stdout":""})())
    assert out==[]
```

- [ ] **Step 2: Run tests, verify they fail** (`pytest agent/tests/test_param_discovery_surface.py -v`) — Expected: FAIL (functions undefined).
- [ ] **Step 3: Add `PARAM_DISCOVERY_ENDPOINT_CAP`, `PARAM_DISCOVERY_HOST_CAP` to `config.py`; implement `select_paramless_endpoints` and `build_param_surface` in `recon_dispatch.py`.** Reuse the existing arjun stdout param-parse from `dispatch_param_discovery_stages` (factor it into a shared `_parse_arjun_params(stdout) -> list[str]` helper). Scope-check each URL via `gate` before any runner call.
- [ ] **Step 4: Run tests, verify pass.**
- [ ] **Step 5: Run `pytest agent/tests -q`; commit** (`feat(recon): param-discovery surface builder re-matrixes arjun params into injection leads`).

---

### Task 2: Wire Fix B into default recon + flag + telemetry + health

**Files:**
- Modify: `agent/orchestrator.py` (call `build_param_surface` in the deterministic recon/triage path, gated by `policy_gate.allows_tool("arjun","recon")` + `--param-discovery`; dedupe hosts via `sd`; emit telemetry; add `--param-discovery` arg)
- Modify: `eval/health_report.py` (grade `param_discovery` subsystem)
- Test: `agent/tests/test_orchestrator_param_discovery.py`, `eval/tests/test_health_report.py` (add case)

**Interfaces:**
- Consumes: Task 1 `select_paramless_endpoints`, `build_param_surface`; `sd.add_surface`, `sd.state`, `policy_gate.allows_tool`, `elog.emit`.
- Produces: surface entries with `case="param-discovery"` present in `sd` before hunt-lead build; `recon_dispatch` event `{new_param_surface_count, endpoints_probed, params_found}`; `param_discovery` health spec.

- [ ] **Step 1: Write failing tests** — (a) with a fake runner + a param-less endpoint in surface, after the recon path `sd` surface contains an xss `param-discovery` lead; (b) `--param-discovery off` ⇒ no arjun run, no new surface; (c) `policy_gate` deny ⇒ `policy_deny` event, no run; (d) health grader marks `param_discovery` FIRED when params_found>0, SKIPPED when the phase ran but found none, DEAD when endpoints_probed>0 and it emitted nothing.
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement the wiring** next to the existing screenshot/service-scan deterministic dispatch (NOT inside the recon-strategist `if theory` block); add `--param-discovery {on,off}` (default on); add the `param_discovery` `Spec(...)` to `health_report.py` keyed on the new event (`requires_event` = endpoints_probed>0).
- [ ] **Step 4: Run tests, verify pass.**
- [ ] **Step 5: `pytest {agent}/tests eval/tests -q`; commit** (`feat(recon): run param-discovery by default (not only under recon-strategist)`).

---

### Task 3: scanner_drive module (Fix A core)

**Files:**
- Create: `agent/scanner_drive.py`
- Modify: `agent/config.py` (add `SCANNER_CONFIRM_CLASSES`, `scanner_drive_budget(live_hosts)`)
- Test: `agent/tests/test_scanner_drive.py`

**Interfaces:**
- Consumes: `scope_gate` (callable `url -> bool`), `runner_fn(tool, target, extra_args) -> ToolResult`, injected `try_reserve() -> bool`.
- Produces:
  - `SCANNER_CONFIRM_CLASSES: dict[str,list[str]] = {"xss":["dalfox","xsstrike"], "dom-xss":["dalfox"]}`
  - `should_drive(lead: dict, verdict: dict, *, has_budget: bool) -> bool` — True iff normalized class in `SCANNER_CONFIRM_CLASSES`, `verdict.get("surface_reached") is True`, no confirmed candidate in verdict, `lead.get("param")` truthy (or class dom-xss), and `has_budget`.
  - `parse_scanner_output(tool: str, stdout: str) -> dict | None` — dalfox: a `[POC]`/`[V]` line ⇒ `{tool,param,context,payload,verified:("[V]" in line),raw_excerpt}`; encoded-reflection-only / clean / error ⇒ None.
  - `drive(lead: dict, *, scope_gate, runner_fn, try_reserve) -> dict | None` — scope-check `lead["url"]` first (fail-closed → None, no reserve, no run); `try_reserve()` False → None; else run first available `SCANNER_CONFIRM_CLASSES[cls]` tool via `runner_fn` with `["-p", lead["param"]]`; `parse_scanner_output`; on evidence return candidate dict `{"vuln_class":cls,"url","param","evidence":<parsed>,"confirmed":false,"source":"scanner_drive"}`, else None.

- [ ] **Step 1: Write failing tests** — `should_drive` truth table (class in/out, surface_reached T/F, candidate present, param present/absent, has_budget F); `parse_scanner_output` table: a `[V]` line → verified evidence, a `[POC]` line → unverified evidence, `&lt;script&gt;` encoded line → None, empty → None; `drive` happy path (fake runner canned `[V]` output → candidate, confirmed False); `drive` out-of-scope → None and runner NOT called and `try_reserve` NOT called; `drive` with `try_reserve` returning False → None, runner NOT called.
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement `agent/scanner_drive.py` + config constants.** Parser keyed on real dalfox markers (`[POC]`,`[V]`,`[G]`) per the dalfox playbook; downgrade on `&lt;`/`&quot;`/`%22` encoded reflections.
- [ ] **Step 4: Run tests, verify pass.**
- [ ] **Step 5: `pytest agent/tests -q`; commit** (`feat(hunt): scanner_drive — deterministic dalfox/xsstrike confirmation module`).

---

### Task 4: Wire Fix A hook (concurrent-safe) + flag + telemetry + health

**Files:**
- Modify: `agent/orchestrator.py` (lead-close path ~`_lead_outcome`/`_run_hunt_lead`: on `surface_reached=True` + no candidate, `scanner_drive.should_drive`→`drive`; thread-safe `try_reserve`; route synthesized candidate through `_validate_candidate`; add `--scanner-drive` arg; emit `scanner_drive` event)
- Modify: `eval/health_report.py` (grade `scanner_drive` subsystem)
- Test: `agent/tests/test_orchestrator_scanner_drive.py`, `eval/tests/test_health_report.py` (add case)

**Interfaces:**
- Consumes: Task 3 `should_drive`/`drive`/`scanner_drive_budget`; `_validate_candidate`, `runner_fn`, `gate`, `elog`.
- Produces: a lock-guarded `try_reserve` closure (`threading.Lock` over budget int + driven-lead-key set); `scanner_drive` event `{fired,tool,param,got_evidence}`; synthesized candidate reaching `_validate_candidate`.

- [ ] **Step 1: Write failing tests** — (a) mock provider returns a hunt reply with `surface_reached:true` and no candidate on an xss lead carrying `param="q"`; fake runner returns a dalfox `[V]` line; assert `_validate_candidate` is called with a `source="scanner_drive"` candidate; (b) out-of-scope lead URL ⇒ drive blocked, no candidate; (c) **concurrency/budget:** call the `try_reserve` closure from N threads with budget=2 ⇒ exactly 2 True returns (lock test); (d) `--scanner-drive off` ⇒ never drives; (e) health grader marks `scanner_drive` DEAD when an eligible xss lead reached surface but it never fired, SKIPPED when no eligible lead.
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement the hook** at the lead-close site; build the `try_reserve` closure with `threading.Lock`; add `--scanner-drive {on,off}` (default on); add the `scanner_drive` `Spec(...)` to `health_report.py`.
- [ ] **Step 4: Run tests, verify pass.**
- [ ] **Step 5: `pytest {agent,arsenal,rag,plugin}/tests eval/tests -q` (full suite green); commit** (`feat(hunt): drive XSS scanner on reflective reached-surface leads (concurrent-safe)`).
