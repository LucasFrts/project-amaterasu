# Grey-box Source Hunting — Phase 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a deterministic ripgrep source miner that folds gated routes, dangerous sinks, and authz-gap routes into the hunt worklist with `file:line` evidence, plus a `--sandbox` blind-benchmark flag and an honest grey-box eval arm.

**Architecture:** A new pure module `agent/source_miner.py` (mirrors `js_api_miner.py`: pure functions over an injected I/O seam) extracts a source catalog and converts it to surface items with the exact `catalog_to_surface` shape plus `evidence`/`gated_by`/`source_grounded`/`sub_type`. The orchestrator folds those items into the existing `seed_surface` seam (no new phase), injects a SOURCE EVIDENCE line into the hunt body, exempts source-grounded leads from the unreachable-streak + quota-demotion penalties, and records a `source_read` provenance marker. Config-gated-off leads land as hypotheses (never confirmed); the 7-Q gate is untouched.

**Tech Stack:** Python 3, ripgrep (`rg`) via subprocess, pytest. Provider/blackboard/scope all injectable (keeps `--mock` honest).

**Spec:** `docs/superpowers/specs/2026-10-19-greybox-source-hunting-design.md`

## Global Constraints

- Package rooting: every import is `amaterasu.<sub>`; tests run from inside the repo (`python3 -m pytest agent/tests`), conftest roots imports — no PYTHONPATH.
- Deterministic-first: Capability A is pure code + ripgrep, **no LLM**.
- Always-on: no per-capability opt-in flag. The only new real flag is `--sandbox`; `--source-dir` is an optional pointer.
- `--sandbox` = BLIND mode: skips all source resolution/reading; sets provenance `source_read=false`.
- Never weaken the 7-Q gate or `_lead_outcome`'s promotion rule. Source leads are never auto-confirmed.
- Surface dedup key is `(url, param, vuln_class)` (`blackboard.add_surface`). New items must key cleanly under it.
- `vuln_class` values normalized via `agent/vuln_catalog.py:normalize_vuln_class`.
- Converter output shape parity with `js_api_miner.catalog_to_surface`: `{url,host,param,vuln_class,impact_tier,rank_boost,method,resource,case,source}` + added `evidence`,`gated_by`,`source_grounded`,`sub_type`.
- Fail-open everywhere: missing/empty/unreadable source, or absent `rg`, must degrade to "no source leads," never crash the hunt.

## Review Focus

- **Missing / empty / unreadable `--source-dir`** → `_source_seed_surface` returns `None`, hunt proceeds on fingerprint (test in Task 3).
- **`rg` not installed** → miner returns an empty catalog, no exception (test in Task 1).
- **`--sandbox` AND `--source-dir` both given** → sandbox wins, no read, provenance `source_read=false` (test in Task 3).
- **A sink with no enclosing route (class-only finding)** → emitted as a class-only `suspected` merge, not a crash, not a bogus `url` (test in Task 2).
- **A config-gated-off lead reaching the end of a run** → never appears in `sd.state["confirmed"]`; appears in `sd.state["hypotheses"]` (test in Task 5).

---

### Task 1: `source_miner.py` extraction core

**Files:**
- Create: `agent/source_miner.py`
- Test: `agent/tests/test_source_miner.py`

**Interfaces:**
- Produces: `mine_source(source_dir: str | Path, *, run_fn=_rg) -> dict` returning
  `{"routes": [Route], "sinks": [Sink], "authz_gaps": [Route]}` where
  `Route = {"path": str, "method": str, "file": str, "line": int, "gated_by": str | None}`
  and `Sink = {"file": str, "line": int, "vuln_class": str, "param": str, "nearest_route": str | None, "snippet": str}`.
  `run_fn(pattern, root) -> list[str]` is the injected ripgrep seam (default shells `rg --json`); tests pass a fake.
- Produces: `SINK_PATTERNS: dict[str, list[str]]` (vuln_class → ripgrep patterns), seeded minimal for Node/JS + Java (ssrf, rce, cmdi, deser, lfi). Exact pattern contents left to builder; start from the spec's priority order.

- [ ] **Step 1: Write failing tests** in `agent/tests/test_source_miner.py`:
  - `test_extracts_gated_route`: a fixture file with `if (config.experimental) { router.post('/x', ...) }` → `routes` contains `{path:'/x', method:'POST', gated_by:'config.experimental', ...}`.
  - `test_extracts_ssrf_sink`: a fixture with an outbound `http.get(userUrl)` → `sinks` contains an entry `vuln_class=='ssrf'` with correct `file`/`line`/`snippet`.
  - `test_authz_gap`: two sibling routes, one with an `authMiddleware` guard and one without → the unguarded one appears in `authz_gaps`.
  - `test_missing_rg_fails_open`: `run_fn` raising `FileNotFoundError` → `mine_source` returns empty lists, no raise.
  - `test_empty_dir`: nonexistent `source_dir` → empty catalog.
- [ ] **Step 2: Run tests, verify they fail** — `python3 -m pytest agent/tests/test_source_miner.py -v` → FAIL (module missing).
- [ ] **Step 3: Implement** `mine_source` + helpers in `agent/source_miner.py`. Parse `rg --json` output in `run_fn`; `gated_by` detection and the authz-gap sibling heuristic are the only judgment calls — keep them regex-driven and documented. Normalize each sink's `vuln_class` via `amaterasu.agent.vuln_catalog.normalize_vuln_class`.
- [ ] **Step 4: Run tests, verify pass.**
- [ ] **Step 5: Commit** — `feat(agent): deterministic source miner (routes/sinks/authz-gaps)`.

### Task 2: `source_catalog_to_surface` converter

**Files:**
- Modify: `agent/source_miner.py`
- Test: `agent/tests/test_source_miner.py`

**Interfaces:**
- Consumes: Task 1's catalog dict; `agent/endpoint_matrix.py:endpoint_vuln_classes`; `js_api_miner` shape as the template.
- Produces: `source_catalog_to_surface(catalog: dict, host: str, *, base_url: str | None = None) -> tuple[list[dict], list[dict]]` → `(surface_items, class_only_suspected)`. Each surface item: the `catalog_to_surface` field set + `case:"source"`, `source:"source_miner"`, `evidence:{file,line,snippet}`, `gated_by:str|None`, `source_grounded:True`, `sub_type:"reachable"|"gated_off"`. `class_only_suspected` is a list of `{"vuln_class","signal","confidence","evidence"}` for sinks with no enclosing route (fed to `triage.merge_suspected`).

- [ ] **Step 1: Write failing tests**:
  - `test_surface_shape_parity`: a route+sink catalog → surface items carry every key `catalog_to_surface` emits, plus the four added keys.
  - `test_gated_route_subtype`: a route with `gated_by` and no attacker-reachable toggle → `sub_type=="gated_off"`; a route reachable via param/privilege → `sub_type=="reachable"`. (Heuristic: `gated_by` set AND gate is a server config → `gated_off`; else `reachable`.)
  - `test_class_only_sink`: a sink with `nearest_route is None` → yields a `class_only_suspected` entry, NOT a surface item with a bogus url.
  - `test_url_builds_against_base`: `base_url="http://localhost:3000"` → item urls use it (loopback/port honored, mirrors `_as_base`).
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement** the converter: reuse `endpoint_vuln_classes` for per-endpoint vuln-class fan-out exactly as `catalog_to_surface` does; route sinks-without-route to `class_only_suspected`.
- [ ] **Step 4: Run, verify pass.**
- [ ] **Step 5: Commit** — `feat(agent): source catalog -> surface + class-only suspected`.

### Task 3: Orchestrator wiring — seed seam, flags, provenance, hunt-body hint

**Files:**
- Modify: `agent/orchestrator.py` (seed assembly `:3046-3062`, pass-through `:3071`; argparse `:2739-2836`; `_hunt_body` `:113`; new helper near other seed helpers `:3418+`)
- Test: `agent/tests/test_source_seed_surface.py`

**Interfaces:**
- Produces: `_source_seed_surface(source_dir: str | None, host: str, *, base_url: str | None, sandbox: bool) -> list[dict] | None` — returns `None` when `source_dir` is falsy, unreadable, or `sandbox` is True; else `source_catalog_to_surface(mine_source(source_dir), host, base_url=base_url)[0]`. Emits one provenance event `elog.emit("subsystem", detail={"name":"source_provenance","source_read":bool})`.
- Consumes: Task 1 `mine_source`, Task 2 `source_catalog_to_surface`.
- Produces (arg surface): `args.source_dir` (`--source-dir`, default None), `args.sandbox` (`--sandbox`, `action="store_true"`).

- [ ] **Step 1: Write failing tests** (use `--mock`-style injected fakes, mirror existing `_crawl_seed_surface` tests):
  - `test_source_seed_folds_into_worklist`: given a fake miner returning one item, `_source_seed_surface` output is unioned into `seed_surface` and survives to a host's `surface` (dedups against a duplicate crawl seed by `(url,param,vuln_class)`).
  - `test_sandbox_skips_resolution`: `sandbox=True` + a valid `source_dir` → returns `None`, miner never called, provenance `source_read=False`.
  - `test_missing_source_dir_fail_open`: `source_dir=None` → `None`, hunt proceeds.
  - `test_hunt_body_injects_source_evidence`: a surface item with `evidence`+`gated_by` → `_hunt_body(item)` contains a `SOURCE EVIDENCE` line naming `file:line` and (for `gated_off`) an "enable-flag-first / record hypothesis" instruction.
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement**: add argparse flags; build `_source_seed_surface`; fold its result into the `crawl_seed` assembly beside `js_seed` (`crawl_seed = (crawl_seed or []) + source_seed`); add the `SOURCE EVIDENCE` branch in `_hunt_body` keyed on `item.get("evidence")`; emit the provenance event once in the run-setup path.
- [ ] **Step 4: Run, verify pass**, plus `python3 -m pytest agent/tests -k "seed or hunt_body"`.
- [ ] **Step 5: Commit** — `feat(agent): wire source seed into seed_surface + --source-dir/--sandbox + provenance`.

### Task 4: Reachability exemption (streak + quota demotion)

**Files:**
- Modify: `agent/orchestrator.py` (`_next_unreachable` `:547`; quota-demotion block `:~2478`; the lead-close call sites that compute `unreachable` and `surface_reached`)
- Test: `agent/tests/test_reachability_exemption.py`

**Interfaces:**
- Modifies: `_next_unreachable(prev: int, *, surface_reached: bool, source_grounded: bool = False) -> int` — a `source_grounded=True` miss returns `prev` unchanged (no increment); everything else unchanged.
- Behavior: the quota-demotion block does not fire for a wave whose closed leads were all `source_grounded` (thread the flag through the same lead/verdict metadata that carries `surface_reached`).

- [ ] **Step 1: Write failing tests**:
  - `test_source_grounded_miss_no_streak`: `_next_unreachable(3, surface_reached=False, source_grounded=True) == 3`; `_next_unreachable(3, surface_reached=False) == 4` (regression).
  - `test_source_grounded_reset_on_reach`: `surface_reached=True` → `0` regardless of flag.
  - `test_quota_not_demoted_for_source_lead`: a closed source-grounded lead that didn't reach surface does not reduce `_host_quota` (assert via the demotion helper with a source-grounded wave outcome).
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement**: add the kwarg + guard; carry `source_grounded` from the surface item into the verdict/outcome record; guard the demotion block.
- [ ] **Step 4: Run, verify pass**, plus full `python3 -m pytest agent/tests -k unreachable`.
- [ ] **Step 5: Commit** — `fix(agent): exempt source-grounded leads from unreachable streak + quota demotion`.

### Task 5: Config-gated hypotheses land in the report (never confirmed)

**Files:**
- Modify: `agent/orchestrator.py` (lead-close path; report-body assembly)
- Test: `agent/tests/test_source_hypotheses.py`

**Interfaces:**
- Behavior: a `sub_type=="gated_off"` source lead that is closed without a live PoC is appended to `sd.state["hypotheses"]` as `{"vuln_class","evidence":{file,line,snippet},"gated_by","source":"source_miner","confirmed":False}` (reusing the existing `hypotheses` state key) and is surfaced in the report under a "Source-grounded hypotheses (unconfirmed)" block. It never enters `sd.state["confirmed"]`.

- [ ] **Step 1: Write failing tests**:
  - `test_gated_off_lead_becomes_hypothesis`: closing a `gated_off` lead with no candidate appends exactly one hypothesis entry; `confirmed` stays empty.
  - `test_reachable_lead_not_auto_hypothesis`: a `sub_type=="reachable"` lead follows the normal path (no forced hypothesis; promotion still needs the 7-Q gate).
  - `test_report_lists_hypotheses`: the report body includes the hypotheses block when `hypotheses` is non-empty and omits it when empty.
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement**: append-on-close for `gated_off`; add the report-body block (deterministic text from state, no new LLM call).
- [ ] **Step 4: Run, verify pass.**
- [ ] **Step 5: Commit** — `feat(agent): source-grounded hypotheses reported, never auto-confirmed`.

### Task 6: Eval grey-box arm + provenance assertions

**Files:**
- Modify: `eval/run_eval.py` (`assert_blackbox` call `:39`, `source_clone` `:218`, `run_benchmark` `:270`)
- Test: `eval/tests/test_greybox_arm.py`

**Interfaces:**
- Produces: a `--greybox` arm on `run_eval` (or `run_benchmark(..., greybox: bool = False)`): black-box arm runs with `--sandbox` and asserts the run's provenance `source_read == false`; grey-box arm passes `--source-dir=eval/targets/<bench>`, asserts `source_read == true`, and reports source-lead count + delta.
- Consumes: the `source_provenance` event from Task 3.

- [ ] **Step 1: Write failing tests** (mock run, no network):
  - `test_blackbox_arm_asserts_no_source_read`: a fake run that recorded `source_read=true` under the black-box arm → the arm raises/fails loud.
  - `test_greybox_arm_requires_source_read`: grey-box arm over a fake run with `source_read=false` → fails loud; with `true` → passes and reports a count.
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement**: read the provenance marker from the run's events/manifest; wire the two assertions; keep `assert_blackbox` as the secondary guard.
- [ ] **Step 4: Run, verify pass**, plus `python3 -m pytest eval/tests -k greybox`.
- [ ] **Step 5: Commit** — `feat(eval): grey-box arm + source_read provenance assertions`.

---

## Notes for the executor

- Run the full suite (`python3 -m pytest {agent,arsenal,rag,plugin}/tests eval/tests`) after Task 6; nothing in Phases 2/3 (analog agents) is in scope here.
- Phases 2 (B1 precise analog) and 3 (B2 speculative analog) get their own plans built on this miner.
