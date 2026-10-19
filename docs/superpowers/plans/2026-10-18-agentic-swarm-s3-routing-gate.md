# Agentic Swarm S3 — Routing Enforcement Gate Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make amaterasu deterministically obey class specialists — every hunt lead whose vuln-class has a specialist skill is dispatched with that skill (dedicated); a class with no specialist emits an explicit `no_specialist` signal and falls to the generic pentester, never a silent downgrade.

**Architecture:** A pure, deterministic resolver (`agent/routing_gate.py`) maps a vuln-class to a `Route(persona, skill, specialist)` using the existing `personas.skill_dir_for`. Fail-closed: a class it cannot resolve to a specialist is reported as `specialist=False`, not guessed into one. One integration seam at the hunt dispatch site threads the lead's class through the gate, passing `dedicated=route.specialist` and the resolved skill, and emits a `no_specialist` event (telemetry + swarm bus) when none exists. No persona reassignment here (that is S1) — the gate preserves today's persona, only enforcing skill specialization + visibility.

**Tech Stack:** Python 3, stdlib + existing `agent/personas.py`; pytest. No new deps.

**Spec:** `docs/superpowers/specs/2026-10-18-agentic-swarm-evolution-design.md` (§7, §11c Q3 — gate runs at dispatch time).

## Global Constraints

- Deterministic only — no LLM in the gate. (spec §7, Design Philosophy)
- Fail-closed: unknown/unspecialized class → explicit `no_specialist`, never a silent generic dispatch. (§7)
- Must not change which hosts/classes are hunted or the budget — only HOW a chosen lead is dispatched (skill + visibility). (scope guard)
- Reuse `personas.skill_dir_for` as the single source of truth for "does a specialist skill exist" — do not duplicate the class→skill table. (DRY)

## Review Focus

- **Class with specialist skill:** a lead `vuln_class="ssrf"` (skill `ssrf-hunting` exists) must dispatch `dedicated=True` with that skill. → Task 1.
- **Class with no specialist skill:** a lead `vuln_class="sector-intel"` (no skill) must yield `specialist=False` and emit exactly one `no_specialist` event, then dispatch generic. → Tasks 1 + 2.
- **Empty/unknown class:** `vuln_class=""` or `None` → `specialist=False`, no crash, generic. → Task 1.
- **Alias class:** a class reached only via `_SKILL_ALIASES` (e.g. an alias→canonical skill) still resolves `specialist=True`. → Task 1.
- **Idempotent emission:** the same unspecialized `(host, class)` dispatched twice does not spam duplicate `no_specialist` events within a run. → Task 2.

---

### Task 1: Routing resolver (`agent/routing_gate.py`)

**Files:**
- Create: `agent/routing_gate.py`
- Test: `agent/tests/test_routing_gate.py`

**Interfaces:**
- Consumes: `personas.skill_dir_for(vuln_class) -> str | None`.
- Produces:
  - `@dataclass(frozen=True) Route: persona: str; skill: str | None; specialist: bool; vuln_class: str`.
  - `resolve(vuln_class: str | None) -> Route` — `skill = personas.skill_dir_for(vuln_class)`; `specialist = skill is not None`; `persona = "hunt"` (S1 may later map authz/logic classes to other personas — out of scope here). `vuln_class` carries the normalized class (or `""`).

- [ ] **Step 1: Write the failing tests**

```python
# agent/tests/test_routing_gate.py
from amaterasu.agent import routing_gate as rg

def test_specialist_class_resolves_dedicated():
    r = rg.resolve("ssrf")
    assert r.specialist is True and r.skill and r.persona == "hunt"

def test_unspecialized_class_is_flagged_not_guessed():
    r = rg.resolve("sector-intel")
    assert r.specialist is False and r.skill is None

def test_empty_class_is_safe():
    for v in ("", None, "   "):
        r = rg.resolve(v)
        assert r.specialist is False and r.skill is None

def test_known_hunting_class_has_skill():
    # idor-hunting / xss-hunting etc. exist as skills
    assert rg.resolve("idor").specialist is True
    assert rg.resolve("xss").specialist is True
```

- [ ] **Step 2: Run to verify fail**

Run: `python3 -m pytest agent/tests/test_routing_gate.py -q`
Expected: FAIL (module not found).

- [ ] **Step 3: Implement `agent/routing_gate.py`**

Thin wrapper over `skill_dir_for`; frozen dataclass; no I/O. Normalize the class via `personas.normalize_vuln_class` for the stored `vuln_class` field (import lazily if needed to avoid cycles).

- [ ] **Step 4: Run to verify pass**

Run: `python3 -m pytest agent/tests/test_routing_gate.py -q`
Expected: PASS (4 tests).

- [ ] **Step 5: Commit**

```bash
git add agent/routing_gate.py agent/tests/test_routing_gate.py
git commit -m "feat(agent): deterministic routing gate — class -> specialist skill, fail-closed"
```

---

### Task 2: Enforce at the hunt dispatch seam (`agent/orchestrator.py`)

**Files:**
- Modify: `agent/orchestrator.py` (the hunt lead dispatch — where `run_agent("hunt", …, vuln_class=…, dedicated=…)` / `build_context(..., dedicated=…)` is chosen per lead; near the per-lead prepare block ~`orchestrator.py:1920-2016`)
- Test: `agent/tests/test_routing_enforcement.py`

**Interfaces:**
- Consumes: `routing_gate.resolve`, `swarm_bus.emit`, the run's `elog`.
- Produces: the per-lead dispatch uses `route = routing_gate.resolve(lead_class)`; passes `dedicated=route.specialist` to the hunt context build; when `not route.specialist`, emits one `no_specialist` event (`elog.emit("no_specialist", host=…, detail={"vuln_class":…})` + `swarm_bus.emit(apex.dir, "no_specialist", {...})`) guarded by a per-run `set[(host, class)]` so it fires once per surface.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_routing_enforcement.py
# Drive a --mock run (FakeProvider) over a host whose suspected classes include
# one with a specialist (e.g. "ssrf") and one without ("sector-intel"); assert
# a no_specialist event is emitted for the latter and not the former, and that
# the specialist lead was dispatched dedicated. Reuse the existing mock-run
# harness/fixtures in test_orchestrator.py (FakeProvider, tmp scope dir).
def test_no_specialist_event_emitted_once(mock_run_factory):   # fixture name per existing suite
    events = mock_run_factory(suspected=["ssrf", "sector-intel"])
    ns = [e for e in events if e["type"] == "no_specialist"]
    assert {e["detail"]["vuln_class"] for e in ns} == {"sector-intel"}
    assert len(ns) == 1
```

- [ ] **Step 2: Run to verify it fails**

Run: `python3 -m pytest agent/tests/test_routing_enforcement.py -q`
Expected: FAIL (no `no_specialist` event). If the existing suite exposes no reusable mock-run fixture, build the smallest one in this test from `FakeProvider` + a tmp scope file, mirroring `test_orchestrator.py`'s setup.

- [ ] **Step 3: Wire the gate into the dispatch seam**

At the per-lead prepare/dispatch, replace the ad-hoc `dedicated` decision with `route = routing_gate.resolve(lead["vuln_class"])`, pass `dedicated=route.specialist`. Keep a `seen_no_specialist: set[tuple[str,str]]` in the run scope; when `not route.specialist and (host,class) not in seen`, emit the event (elog + bus) and add to the set. Do not alter budget, ranking, or which leads are selected.

- [ ] **Step 4: Run to verify pass**

Run: `python3 -m pytest agent/tests/test_routing_enforcement.py -q` then `python3 -m pytest agent/tests/test_orchestrator.py -q --timeout=150`
Expected: PASS (new test; orchestrator suite still green).

- [ ] **Step 5: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_routing_enforcement.py
git commit -m "feat(agent): enforce specialist routing at dispatch — explicit no_specialist, no silent generic"
```

---

## Notes for the executor

- Task 1 is a pure leaf module (parallelizable). Task 2 is orchestrator integration — do it after Task 1 and after S0 is green.
- After both, run `python3 -m pytest agent/tests -q --timeout=150` and record the count.
- The gate deliberately does NOT reassign personas (idor→auth_hunt, business-logic→logic_hunt). That is S1's persona reorg; keeping it out here isolates the enforcement change and keeps the diff reviewable.
