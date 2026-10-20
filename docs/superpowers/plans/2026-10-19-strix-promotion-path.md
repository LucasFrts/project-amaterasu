# Strix Promotion Path Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make strix findings reach `confirmed`/reported by feeding each in-scope finding back into the native per-lead hunt dispatch for a real request/response re-probe, instead of dead-ending as an unread hypothesis.

**Architecture:** A pure mapping (`strix finding → surface lead`, class coerced), a module-level orchestration helper `promote_strix_leads` that filters already-hunted leads / ranks by severity / caps / drives an injected re-hunt-and-merge seam, and a thin wiring into the `strix_exploit` phase that passes the real per-lead dispatch (`_hunt_one_lead` + `_process_hunt_result`). The hypothesis ingest and all scope/safety gates are unchanged; promotion rides the existing `evidence.gate()` path only.

**Tech Stack:** Python 3, pytest. Modules: `agent/strix_integration.py`, `agent/strix_promote.py` (new), `agent/config.py`, `agent/orchestrator.py`.

**Spec:** docs/superpowers/specs/2026-10-19-strix-promotion-path-design.md

## Global Constraints

- Promotion to a candidate happens ONLY through the native hunt dispatch + `evidence.gate()`; a strix finding's own report is never classified as a candidate directly.
- `ingest_strix_run`'s existing hypothesis writes + mandatory `scope_audit` stay unchanged; the new surface-lead path is additive.
- `--mock` and tests never spawn a real hunt: the re-hunt is reached only through an injected seam that mock/tests replace with a fake.
- `vuln_catalog.coerce_vuln_class` (shipped `ebf8698`) canonicalises strix's freeform `cwe`/`title` class.
- A strix lead whose `(url, param, vuln_class)` was already hunted this run is skipped.
- `STRIX_REHUNT_CAP` is the single source of the per-run re-hunt cap; don't hardcode.

## Review Focus

- **Promotion without native evidence** — a strix finding must NOT become a candidate except via the re-hunt's `evidence.gate()` result. Pinned by Task 3 `test_promote_only_counts_candidates_from_rehunt` (a rehunt_fn that returns "no candidate" yields 0 promoted; add_hypothesis still happened in ingest).
- **Out-of-scope strix finding** — must never be seeded or re-hunted. Pinned by Task 1 `test_leads_exclude_out_of_scope` (reuses the ingest scope_audit path).
- **Already-hunted lead re-hunted again** — wastes budget / double-reports. Pinned by Task 3 `test_promote_skips_already_hunted`.
- **Cap exceeded on a finding-heavy run** — Pinned by Task 3 `test_promote_respects_cap_ranked_by_severity`.
- **`--mock` spawns a real hunt** — Pinned by Task 4 `test_strix_block_mock_skips_rehunt` (mock path passes no real seam; promote not invoked / rehunt_fn None → 0, no provider touched).

---

### Task 1: `to_surface_lead` + in-scope lead collection

**Files:**
- Modify: `agent/strix_integration.py`
- Test: `agent/tests/test_strix_surface_leads.py`

**Interfaces:**
- Consumes: a strix finding dict (keys as in `to_hypothesis`: `cwe`/`title`, `endpoint`/`target`, `method`, `severity`, `id`, `poc_description`/`evidence`), `vuln_catalog.coerce_vuln_class`, the existing `scope_audit` + `_finding_scope_text`.
- Produces: `to_surface_lead(finding: dict) -> dict` and `strix_surface_leads(run_dir, scope_gate) -> list[dict]` (in-scope findings only, each a surface lead; mirrors `ingest_strix_run`'s parse + scope filter without touching the hypothesis writes).

- [ ] **Step 1: Write failing tests**

```python
# agent/tests/test_strix_surface_leads.py
from amaterasu.agent.strix_integration import to_surface_lead

def test_to_surface_lead_maps_and_coerces_class():
    f = {"id": "s1", "title": "reflected xss / log injection", "endpoint": "https://h/x?q=1",
         "method": "GET", "severity": "high", "poc_description": "marker reflected"}
    lead = to_surface_lead(f)
    assert lead["vuln_class"] == "xss"           # freeform title coerced
    assert lead["url"] == "https://h/x?q=1"
    assert lead["case"] == "strix" and lead["source"] == "strix"
    assert lead["strix_finding_id"] == "s1"
    assert lead["severity"] == "high"

def test_to_surface_lead_uses_cwe_then_title():
    assert to_surface_lead({"id": "s2", "cwe": "sqli (union-based)", "target": "https://h/a"})["vuln_class"] == "sqli"
```

- [ ] **Step 2: Run — expect fail** (`ImportError: to_surface_lead`).
  Run: `python3 -m pytest agent/tests/test_strix_surface_leads.py -q`

- [ ] **Step 3: Implement** `to_surface_lead` (mirror `to_hypothesis` field extraction; `vuln_class = coerce_vuln_class(cwe or title or "unknown")`; carry `url/host/param/method/severity/impact_tier?/case:"strix"/source:"strix"/strix_finding_id/seed(evidence)`) and `strix_surface_leads(run_dir, scope_gate)` (reuse `parse_findings` + `_finding_scope_text` + `scope_audit`; return `[to_surface_lead(f) for in-scope f]`).

- [ ] **Step 4: Add the scope-exclusion test + run green**

```python
def test_leads_exclude_out_of_scope(tmp_path):
    # a finding whose text touches an out-of-scope host is not seeded
    # (write a vulnerabilities.json, a scope_gate allowing only in-scope host)
```
  Run: `python3 -m pytest agent/tests/test_strix_surface_leads.py -q` → PASS.

- [ ] **Step 5: Commit** (`git add agent/strix_integration.py agent/tests/test_strix_surface_leads.py`).

---

### Task 2: `promote_strix_leads` orchestration helper (new module)

**Files:**
- Create: `agent/strix_promote.py`
- Modify: `agent/config.py` (`STRIX_REHUNT_CAP = 3`)
- Test: `agent/tests/test_strix_promote.py`

**Interfaces:**
- Consumes: leads (from Task 1), `config.STRIX_REHUNT_CAP`, `strix_integration._SEVERITY_RANK`.
- Produces: `promote_strix_leads(leads, *, already_hunted: set, cap: int, rehunt_fn, candidates_before_fn, severity_rank=_SEVERITY_RANK) -> dict` where `rehunt_fn(lead) -> None` drives one native re-hunt+merge (candidates land as a side effect, same as the main wave), `candidates_before_fn() -> int` reads the current candidate count so the helper can attribute new candidates. Returns `{"seeded": n, "rehunted": k, "candidates": c}`. Pure control flow; all I/O injected.

- [ ] **Step 1: Write failing tests** (fakes only; no orchestrator import)

```python
# agent/tests/test_strix_promote.py
from amaterasu.agent.strix_promote import promote_strix_leads

def _lead(url, cls, sev="high"): return {"url": url, "param": None, "vuln_class": cls, "severity": sev}

def test_promote_skips_already_hunted():
    leads = [_lead("u1","sqli"), _lead("u2","xss")]
    hunted = {("u1", None, "sqli")}
    calls = []
    r = promote_strix_leads(leads, already_hunted=hunted, cap=5,
                            rehunt_fn=lambda L: calls.append(L["url"]),
                            candidates_before_fn=lambda: 0)
    assert calls == ["u2"] and r["rehunted"] == 1

def test_promote_respects_cap_ranked_by_severity():
    leads = [_lead("u1","sqli","low"), _lead("u2","rce","critical"), _lead("u3","xss","high")]
    calls = []
    promote_strix_leads(leads, already_hunted=set(), cap=2,
                        rehunt_fn=lambda L: calls.append(L["url"]),
                        candidates_before_fn=lambda: 0)
    assert calls == ["u2", "u3"]   # critical, then high; low dropped by cap

def test_promote_only_counts_candidates_from_rehunt():
    # candidate count goes 0 -> 1 across the single rehunt => candidates==1
    state = {"n": 0}
    def rehunt(L): state["n"] = 1
    r = promote_strix_leads([_lead("u1","sqli")], already_hunted=set(), cap=5,
                            rehunt_fn=rehunt, candidates_before_fn=lambda: state["n"])
    assert r["candidates"] == 1

def test_promote_none_rehunt_fn_is_noop():
    r = promote_strix_leads([_lead("u1","sqli")], already_hunted=set(), cap=5,
                            rehunt_fn=None, candidates_before_fn=lambda: 0)
    assert r["rehunted"] == 0 and r["candidates"] == 0
```

- [ ] **Step 2: Run — expect fail.**

- [ ] **Step 3: Implement** `promote_strix_leads`: dedup/skip by `(url, param, vuln_class)` against `already_hunted`; stable-sort survivors by `severity_rank.get(sev.lower(), 99)`; take `cap`; for each, snapshot `candidates_before_fn()`, call `rehunt_fn(lead)` (skip all if `None`), re-read `candidates_before_fn()` and add the delta to the candidate count. Return counts. Add `STRIX_REHUNT_CAP = 3` to `config.py`.

- [ ] **Step 4: Run green.**

- [ ] **Step 5: Commit** (`agent/strix_promote.py agent/config.py agent/tests/test_strix_promote.py`).

---

### Task 3: Wire into the `strix_exploit` phase

**Files:**
- Modify: `agent/orchestrator.py` (the `strix_exploit` block ~2639-2645)
- Test: `agent/tests/test_strix_promote_wiring.py`

**Interfaces:**
- Consumes: `strix_integration.strix_surface_leads`, `strix_promote.promote_strix_leads`, `config.STRIX_REHUNT_CAP`, the in-scope `_hunt_one_lead` + `_process_hunt_result` (both already in `run()` scope at the block), `_sd`, `gate`, `provider`, `in_scope`, `elog`, the `pick`/`think` model helpers.
- Produces: after `ingest_strix_run`, seeds `_sd.add_surface(leads)`, builds `already_hunted` from `_sd.state` tested keys, and calls `promote_strix_leads(...)` with a real `rehunt_fn` that builds a hunt `item` from the lead and runs `_hunt_one_lead(...)` then `_process_hunt_result(...)` so a confirmed lead lands as a candidate. Emits `strix_promoted`. Under `--mock` or when no provider hunt is possible, `rehunt_fn=None`.

- [ ] **Step 1: Write failing test** — drive `run()` in `--mock` with a stubbed strix result that yields a findings dir, assert: (a) mock path never calls a real `_hunt_one_lead` (patch it to raise), (b) a `strix_promoted` event is emitted with `rehunted:0` under mock. Mirror the existing `test_strix_gate.py` / mock-run harness.

- [ ] **Step 2: Run — expect fail** (no `strix_promoted` event / AttributeError).

- [ ] **Step 3: Implement** the wiring. Define the real `rehunt_fn` inline (closes over provider/in_scope/_sd/pick/think): map lead→`item`, call `_hunt_one_lead(item, on_lap=<bounded>, resumed=False, host_mem=[], session=None, briefing="", in_scope=in_scope, provider=provider, model=pick("hunt", case="seed"), max_turns=<bounded>, thinking=think("hunt"), compaction=compaction, scenarios=None, confirmed=<snapshot>)` → `hres`, then `_process_hunt_result(hres, item, key, key, cands_before, probes_before, fresh_intel=[], no_progress=0, lead)`. Guard with the mock/senior checks already in `run()` so `rehunt_fn=None` under `--mock`. Emit `strix_promoted` with the returned counts.

- [ ] **Step 4: Run green** (`python3 -m pytest agent/tests/test_strix_promote_wiring.py -q`).

- [ ] **Step 5: Commit.**

---

### Task 4: End-to-end — a promoted candidate reaches validate

**Files:**
- Test: `agent/tests/test_strix_promote_e2e.py`

**Interfaces:**
- Consumes: the Task 3 wiring + a fake `rehunt_fn` that promotes one candidate.

- [ ] **Step 1: Write the test** — assert that when the re-hunt seam promotes a candidate during `strix_exploit`, that candidate is present on `_sd`'s candidate set in the shape `validate` consumes (i.e. the same list `validate` reads). This closes the spec's "validate consumes strix_exploit-added candidates" verification. Use the smallest harness that exercises the block + a fake that calls `_sd.add_candidate(...)` once.

- [ ] **Step 2: Run — expect fail if the wiring doesn't surface the candidate where validate reads it.**

- [ ] **Step 3: Fix wiring if needed** (the re-hunt must add through the same path validate's candidate set reads).

- [ ] **Step 4: Run green.**

- [ ] **Step 5: Commit.**

---

## Final

Full suite `python3 -m pytest agent/tests arsenal/tests eval/tests` green, then whole-branch review.
