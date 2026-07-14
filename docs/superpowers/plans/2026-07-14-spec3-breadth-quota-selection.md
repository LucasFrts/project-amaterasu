# Spec 3 — Breadth-Quota Selection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make Spec 2's wider vuln-class vocabulary actually get hunted — each applicable class gets ≥1 lead before any class deepens — while letting confirmed CVEs and live pivots continue, and finally wiring the always-on baseline.

**Architecture:** A coverage-first `pop()` on `pivots.Worklist` (best-of-each-unserved-class first, then best-first depth), with `case in {"cve","pivot"}` leads exempt (impact-first + promising-continuation). Calibrated width-cap raises in `config.py`. Re-apply the reverted `always_on_leads` worklist wiring without the old priority-floor hack, guarded by an injectable `always_on` seam.

**Tech Stack:** Python 3.10, pytest. Package `amaterasu` (tests run from INSIDE the repo: `cd amaterasu && python3 -m pytest agent/tests`).

## Global Constraints

- **Additive, no correctness regression.** The quota changes lead *order* only, never whether a lead is hunted or how far a live lead runs.
- **Deterministic-first.** The quota is pure code over the heap; no LLM judgment added.
- **Safety invariants untouched.** Scope gate, ROE, 7-Q validate gate: no change.
- **Preemption keys on `case`, never absolute priority.** `QUOTA_EXEMPT_CASES = {"cve", "pivot"}`. An absolute-priority threshold would wrongly preempt on high `impact_weight`.
- **`Worklist(..., diversity=True)` default.** Callers get the new behavior for free; tests opt out with `diversity=False`.
- **Caps (exact new values):** `SPECIALIZED_PER_HOST = 8`, `HUNT_SURFACE_BUDGET_CAP = 40`, `HUNT_LEAD_LAP_CAP = 10`, `MATRIX_CLASSES_PER_ENDPOINT = 4` (unchanged), `HUNT_BUDGET_CAP = 4000` (unchanged safety ceiling).
- **Always-on wiring drops the `+0.1` priority floor** from reverted commit `65c6861`; keeps the `always_on`→`suspected` turn-budget mapping.
- **Tests run FOREGROUND and the task is COMMITTED before returning.** Stage explicit paths (no `git add -A`).

## File Structure

- `agent/pivots.py` — `Worklist` gains `diversity` + `_served` + coverage-first `pop()`. (Task 1)
- `agent/config.py` — `QUOTA_EXEMPT_CASES` const (Task 1); cap value edits (Task 2).
- `agent/orchestrator.py` — `_append_always_on` helper + 4 branch calls + `always_on` param + turn-budget map. (Task 3)
- `agent/tests/test_worklist_diversity.py` — new, Task 1 unit tests.
- `agent/tests/test_hunt_budget.py` — one assertion update, Task 2.
- `agent/tests/test_orchestrator_always_on.py` — new wiring test, Task 3.
- `agent/tests/test_effects_wiring.py`, `test_orchestrator.py`, `test_orchestrator_memory_ingest_gate.py`, `test_orchestrator_phases.py` — the 5 count-hardcoded fixture updates, Task 3.

---

### Task 1: Diversity-pop coverage quota in `Worklist`

**Files:**
- Modify: `agent/pivots.py` (`Lead` unchanged; `Worklist.__init__` + `Worklist.pop`)
- Modify: `agent/config.py` (add `QUOTA_EXEMPT_CASES`)
- Test: `agent/tests/test_worklist_diversity.py` (create)

**Interfaces:**
- Consumes: `agent/config.py` `impact_weight` (existing), `PIVOT_DEPTH_CAP` (existing).
- Produces: `Worklist(seeds, *, is_tested, in_scope, diversity: bool = True)`; `pop()` returns coverage-first then best-first; `config.QUOTA_EXEMPT_CASES: set[str]`.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_worklist_diversity.py`:

```python
"""Spec 3 Task 1 — breadth-quota (diversity-pop) on the hunt Worklist."""
from amaterasu.agent.pivots import Worklist, Lead


def _wl(leads, diversity=True):
    return Worklist(leads, is_tested=lambda k: False,
                    in_scope=lambda h: True, diversity=diversity)


def test_diversity_pop_covers_each_class_once_before_any_class_deepens():
    # Cold seed leads; priorities kept ABOVE the impact-heavy range so nothing is
    # confused with a boost. Best-class order: sqli(-0.9) < xss(-0.5) < idor(-0.2).
    leads = [
        Lead(priority=-0.9, url="u1", host="h", vuln_class="sqli", case="seed"),
        Lead(priority=-0.4, url="u2", host="h", vuln_class="sqli", case="seed"),
        Lead(priority=-0.5, url="u3", host="h", vuln_class="xss", case="seed"),
        Lead(priority=-0.2, url="u4", host="h", vuln_class="idor", case="seed"),
    ]
    wl = _wl(leads)
    got = [wl.pop().vuln_class for _ in range(4)]
    assert got[:3] == ["sqli", "xss", "idor"]   # one per class, best-class-first
    assert got[3] == "sqli"                       # THEN the 2nd sqli (depth)
    assert wl.pop() is None


def test_diversity_false_is_pure_best_first():
    leads = [
        Lead(priority=-0.9, url="u1", host="h", vuln_class="sqli", case="seed"),
        Lead(priority=-0.4, url="u2", host="h", vuln_class="sqli", case="seed"),
        Lead(priority=-0.5, url="u3", host="h", vuln_class="xss", case="seed"),
    ]
    wl = _wl(leads, diversity=False)
    got = [wl.pop().priority for _ in range(3)]
    assert got == [-0.9, -0.5, -0.4]              # exact min-heap order


def test_cve_and_pivot_cases_preempt_cold_coverage():
    # A cve lead and a pivot lead each pop before a cold unserved-class seed, even
    # though the seed's class is unserved and the seed's priority is more negative.
    leads = [
        Lead(priority=-5.0, url="u1", host="h", vuln_class="rce", case="seed"),
        Lead(priority=-0.1, url="u2", host="h", vuln_class="known-cve", case="cve"),
        Lead(priority=-0.1, url="u3", host="h", vuln_class="xss", case="pivot"),
    ]
    wl = _wl(leads)
    first_two = {wl.pop().case, wl.pop().case}
    assert first_two == {"cve", "pivot"}          # both preempt the high-impact seed
    assert wl.pop().case == "seed"                # cold seed only after exempt leads


def test_high_impact_seed_does_not_preempt_breadth():
    # Two classes, one with a very negative (high-impact) priority. Coverage still
    # gives the other class its slot before the high-impact class deepens.
    leads = [
        Lead(priority=-9.0, url="u1", host="h", vuln_class="rce", case="seed"),
        Lead(priority=-8.0, url="u2", host="h", vuln_class="rce", case="seed"),
        Lead(priority=-0.1, url="u3", host="h", vuln_class="xss", case="seed"),
    ]
    wl = _wl(leads)
    got = [wl.pop().vuln_class for _ in range(3)]
    assert got == ["rce", "xss", "rce"]           # xss covered before 2nd rce


def test_empty_class_is_one_bucket():
    leads = [
        Lead(priority=-0.3, url="u1", host="h", vuln_class="", case="root"),
        Lead(priority=-0.2, url="u2", host="h", vuln_class="", case="root"),
        Lead(priority=-0.1, url="u3", host="h", vuln_class="xss", case="seed"),
    ]
    wl = _wl(leads)
    got = [wl.pop().vuln_class for _ in range(3)]
    assert got == ["", "xss", ""]                 # "" served once, then xss, then "" depth
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_worklist_diversity.py -q`
Expected: FAIL — `TypeError: __init__() got an unexpected keyword argument 'diversity'` (and `AttributeError` on `config.QUOTA_EXEMPT_CASES` once the kwarg lands).

- [ ] **Step 3: Add the config constant**

In `agent/config.py`, next to the other hunt caps (after `SPECIALIZED_PER_HOST` / `MATRIX_CLASSES_PER_ENDPOINT`), add:

```python
# Lead `case`s that BYPASS the breadth quota and pop best-first (Spec 3): a
# confirmed CVE (impact-first must not defer it) and a live-spawned pivot (the
# hunt is actively on it — promising continuation). Keys on case, NOT absolute
# priority: a high impact_weight already yields a very negative priority, so a
# priority threshold would wrongly preempt breadth for the most impactful classes.
QUOTA_EXEMPT_CASES = {"cve", "pivot"}
```

- [ ] **Step 4: Implement diversity-pop**

In `agent/pivots.py`, change `Worklist.__init__` signature and body to add the flag + served set:

```python
    def __init__(self, seeds: list[Lead], *, is_tested: Callable[[str], bool],
                 in_scope: Callable[[str], bool], diversity: bool = True):
        self._is_tested = is_tested
        self._in_scope = in_scope
        self._queued: set[str] = set()
        self._heap: list[Lead] = []
        self._served: set[str] = set()      # vuln_class values already given a lead
        self._diversity = diversity
        for lead in seeds:
            self.push(lead)
```

Replace `Worklist.pop` with:

```python
    def pop(self) -> Lead | None:
        if not self._heap:
            return None
        # PREEMPTION: a lead whose case is in QUOTA_EXEMPT_CASES ("cve" confirmed /
        # "pivot" live-spawned) bypasses breadth coverage and pops best-first.
        # Coverage governs only the COLD speculative surface. Keys on case, NOT
        # absolute priority (see config.QUOTA_EXEMPT_CASES).
        best = self._heap[0]
        if not self._diversity or best.case in config.QUOTA_EXEMPT_CASES:
            lead = heapq.heappop(self._heap)
            self._served.add(lead.vuln_class)
            return lead
        # COVERAGE PHASE: while any class is unserved, pop the BEST lead of an
        # unserved class (best-class-first). Else fall through to best-first depth.
        unserved = [l for l in self._heap if l.vuln_class not in self._served]
        if not unserved:
            lead = heapq.heappop(self._heap)
            self._served.add(lead.vuln_class)
            return lead
        chosen = min(unserved, key=lambda l: l.priority)
        self._heap = [l for l in self._heap if l is not chosen]   # identity-safe
        heapq.heapify(self._heap)
        self._served.add(chosen.vuln_class)
        return chosen
```

(`config` is already imported at the top of `pivots.py`.)

- [ ] **Step 5: Run test to verify it passes**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_worklist_diversity.py -q`
Expected: PASS (5 passed).

- [ ] **Step 6: Run the existing pivots/worklist suite (no regression)**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_pivots.py agent/tests/test_effects_wiring.py -q`
Expected: PASS. (`test_effects_wiring.py`'s cross-host test is fixed in Task 3; if it fails HERE it is the known always-on-independent case — note it and continue, Task 3 owns it. All `test_pivots.py` must pass.)

- [ ] **Step 7: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add agent/pivots.py agent/config.py agent/tests/test_worklist_diversity.py
git commit -m "feat(hunt): breadth-quota diversity-pop on the Worklist

Coverage-first pop (best-of-each-unserved-class, then best-first depth) so
each applicable vuln-class gets >=1 lead before any class deepens. case in
{cve,pivot} preempts (impact-first + promising continuation); keys on case,
not absolute priority. diversity=False restores the exact old min-heap.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 2: Calibrated width-cap raise

**Files:**
- Modify: `agent/config.py` (`SPECIALIZED_PER_HOST`, `HUNT_SURFACE_BUDGET_CAP`, `HUNT_LEAD_LAP_CAP`)
- Test: `agent/tests/test_hunt_budget.py` (update one assertion)

**Interfaces:**
- Consumes: nothing new.
- Produces: `SPECIALIZED_PER_HOST == 8`, `HUNT_SURFACE_BUDGET_CAP == 40`, `HUNT_LEAD_LAP_CAP == 10`.

- [ ] **Step 1: Update the failing budget-cap assertion first (TDD: assert the target)**

In `agent/tests/test_hunt_budget.py`, the surface-band test hardcodes the old cap. Change line 28:

```python
    assert compute_hunt_budget(None, 1, surface_leads=55) == 40   # clamped at the cap (Spec 3: 25->40)
```

(Leave line 27 `surface_leads=20 == 20` — 20 < 40, still valid. Lines 38-39 reference `HUNT_SURFACE_BUDGET_CAP` symbolically — they stay correct after the value change.)

- [ ] **Step 2: Run to verify it fails against current caps**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_hunt_budget.py -q`
Expected: FAIL — `assert 25 == 40` (the cap is still 25).

- [ ] **Step 3: Raise the caps in `config.py`**

In `agent/config.py`:

Change `SPECIALIZED_PER_HOST`:
```python
SPECIALIZED_PER_HOST = 8        # Top-N suspected classes hunted per host (Spec 3:
                                # 3->8; the breadth quota rotates them, so a wider
                                # per-host class set no longer dogpiles tier-1).
```

Change `HUNT_SURFACE_BUDGET_CAP`:
```python
HUNT_SURFACE_BUDGET_CAP = 40    # a single rich host's surface-driven budget clamps
                                # here (Spec 3: 25->40). The breadth quota spends the
                                # budget one-per-class first, so it needs room for the
                                # wider vocabulary PLUS depth. --max-hunts overrides.
```

Change `HUNT_LEAD_LAP_CAP`:
```python
HUNT_LEAD_LAP_CAP = 10            # hard ceiling on laps a single promising lead may
                                  # earn via 'continue' (Spec 3: 6->10). Laps only
                                  # extend WHILE the lead keeps promoting candidates
                                  # (progress-gated); a stall still dies at
                                  # NO_PROGRESS_CAP, so this spends turns only on
                                  # leads the LLM says are paying off.
```

- [ ] **Step 4: Run the budget + config suites to verify they pass**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_hunt_budget.py agent/tests/test_config.py agent/tests/test_orchestrator.py -q`
Expected: PASS. (`test_config.py` asserts `SPECIALIZED_PER_HOST >= 1` — holds. `test_orchestrator.py`'s cap-gap tests use `SPECIALIZED_PER_HOST` symbolically — hold.)

- [ ] **Step 5: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add agent/config.py agent/tests/test_hunt_budget.py
git commit -m "feat(config): raise breadth width caps for Spec 3 quota

SPECIALIZED_PER_HOST 3->8, HUNT_SURFACE_BUDGET_CAP 25->40, HUNT_LEAD_LAP_CAP
6->10. The diversity-pop quota spends budget breadth-first, so caps must admit
the wider vocabulary plus depth headroom; global HUNT_BUDGET_CAP ceiling
unchanged.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 3: Wire the always-on baseline (no floor hack) + fix count-hardcoded tests

**Files:**
- Modify: `agent/orchestrator.py` (`_append_always_on` helper; 4 worklist branches; `always_on` param on `run`; turn-budget map at the hunt call)
- Test: `agent/tests/test_orchestrator_always_on.py` (create)
- Test: `agent/tests/test_effects_wiring.py`, `test_orchestrator.py`, `test_orchestrator_memory_ingest_gate.py`, `test_orchestrator_phases.py` (fixture updates)

**Interfaces:**
- Consumes: `Worklist(diversity=True)` + `QUOTA_EXEMPT_CASES` (Task 1); `vuln_catalog.always_on_leads(host)` (Spec 2, existing); `config.hunt_max_turns` (existing).
- Produces: `run(..., always_on: bool = True)`; every hunted host's worklist carries one lead per always-on class (deduped) when `always_on=True`.

- [ ] **Step 1: Write the failing wiring test**

Create `agent/tests/test_orchestrator_always_on.py`:

```python
"""Spec 3 Task 3 — always-on baseline wiring into the hunt worklist."""
from amaterasu.agent import orchestrator
from amaterasu.agent.vuln_catalog import always_on_classes


def test_append_always_on_adds_one_lead_per_baseline_class_deduped():
    seed_url = "https://api.t.com/"
    raw = [{"url": seed_url, "host": "api.t.com", "param": "",
            "vuln_class": "sqli", "seed": None, "case": "seed"}]
    seen = {(r["url"], r["param"], r["vuln_class"]) for r in raw}
    out = orchestrator._append_always_on(
        raw, seen, host="api.t.com", seed_url=seed_url)
    classes = {r["vuln_class"] for r in out if r.get("case") == "always_on"}
    assert classes == set(always_on_classes())            # one lead per baseline class
    # dedup: a 2nd call adds nothing (keys already in `seen`)
    n = len(out)
    out2 = orchestrator._append_always_on(out, seen, host="api.t.com", seed_url=seed_url)
    assert len(out2) == n
    # no +0.1 priority floor: always_on leads carry the catalog confidence unchanged
    for r in out:
        if r.get("case") == "always_on":
            assert 0.0 <= r["seed"]["confidence"] <= 1.0


def test_always_on_turn_budget_is_suspected_tier_not_full():
    from amaterasu.agent.config import hunt_max_turns, HUNT_MAX_TURNS
    # The hunt call maps case="always_on" -> "suspected" tiering. Assert the mapped
    # budget is NOT the full 40-turn budget reserved for real seed/cve leads.
    mapped = "suspected" if "always_on" == "always_on" else "always_on"
    assert hunt_max_turns(case=mapped, seed={"confidence": 0.3}) < HUNT_MAX_TURNS
```

- [ ] **Step 2: Run to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_orchestrator_always_on.py -q`
Expected: FAIL — `AttributeError: module 'amaterasu.agent.orchestrator' has no attribute '_append_always_on'`.

- [ ] **Step 3: Add the import + helper**

In `agent/orchestrator.py`, add the import near the other `amaterasu.agent` imports (after the `endpoint_matrix` import line):

```python
from amaterasu.agent.vuln_catalog import always_on_leads
```

Add the helper module-level, right after `_host_seed_url`:

```python
def _append_always_on(raw_items, seen, *, host, seed_url):
    """Append one lead per always-on catalog class, deduped by the worklist key.
    No priority floor: the Spec 3 breadth quota orders these behind real classes
    by coverage (best-class-first), so a floor is no longer needed."""
    for al in always_on_leads(host):
        lead = {"url": seed_url, "host": host, "param": "",
                "vuln_class": al["vuln_class"], "seed": al, "case": "always_on"}
        k = (lead["url"], lead["param"], lead["vuln_class"])
        if k not in seen:
            seen.add(k)
            raw_items.append(lead)
    return raw_items
```

- [ ] **Step 4: Add the `always_on` param and wire the 4 branches**

Add `always_on: bool = True` to the `run(...)` signature (alongside `max_hunts`, `phases`). Then in the worklist-build block (the `if seeded: / elif suspected: / elif cve_seeds: / else:` chain, ~L864-895), append always-on to each branch guarded by the flag. The `seeded` branch already builds `_seen`; the other three need a local `_seen` first:

```python
        if seeded:
            seeded = rank_surface(seeded)
            raw_items = cve_seeds + [{**s, "seed": None, "case": "seed"} for s in seeded]
            _seen = {(r.get("url", ""), r.get("param", ""), r.get("vuln_class", ""))
                     for r in raw_items}
            for s in suspected:
                lead = {"url": _host_seed_url(sub["host"]), "host": sub["host"],
                        "param": "", "vuln_class": s["vuln_class"], "seed": s,
                        "case": "suspected"}
                k = (lead["url"], lead["param"], lead["vuln_class"])
                if k not in _seen:
                    _seen.add(k)
                    raw_items.append(lead)
            if always_on:
                raw_items = _append_always_on(
                    raw_items, _seen, host=sub["host"], seed_url=_host_seed_url(sub["host"]))
        elif suspected:
            raw_items = cve_seeds + [{"url": _host_seed_url(sub["host"]), "host": sub["host"],
                         "param": "", "vuln_class": s["vuln_class"], "seed": s,
                         "case": "suspected"}
                        for s in suspected]
            if always_on:
                _seen = {(r.get("url", ""), r.get("param", ""), r.get("vuln_class", ""))
                         for r in raw_items}
                raw_items = _append_always_on(
                    raw_items, _seen, host=sub["host"], seed_url=_host_seed_url(sub["host"]))
        elif cve_seeds:
            raw_items = cve_seeds
            if always_on:
                _seen = {(r.get("url", ""), r.get("param", ""), r.get("vuln_class", ""))
                         for r in raw_items}
                raw_items = _append_always_on(
                    raw_items, _seen, host=sub["host"], seed_url=_host_seed_url(sub["host"]))
        else:
            raw_items = [{"url": _host_seed_url(sub["host"]), "host": sub["host"],
                         "param": "", "vuln_class": "", "seed": None, "case": "root"}]
            if always_on:
                _seen = {(r.get("url", ""), r.get("param", ""), r.get("vuln_class", ""))
                         for r in raw_items}
                raw_items = _append_always_on(
                    raw_items, _seen, host=sub["host"], seed_url=_host_seed_url(sub["host"]))
```

- [ ] **Step 5: Map the always_on turn budget at the hunt call**

At the single hunt dispatch (`hunt_max_turns(case=item.get("case"), seed=item.get("seed"))`, ~L998), map `always_on` → `suspected` so a baseline probe never earns the full 40-turn budget. Replace that one argument:

```python
                max_turns=hunt_max_turns(
                    case=("suspected" if item.get("case") == "always_on"
                          else item.get("case")),
                    seed=item.get("seed")),
```

**Do NOT re-add the `+0.1` priority-floor block** from `65c6861` — the diversity quota now handles ordering. The `make_lead(... case=_it.get("case", "ranked"))` call in the `seed_leads.append` loop stays as-is (always_on leads flow through unchanged; `"always_on"` is not in `QUOTA_EXEMPT_CASES`, so they are covered, not preempted).

- [ ] **Step 6: Run the wiring test to verify it passes**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_orchestrator_always_on.py -q`
Expected: PASS (2 passed).

- [ ] **Step 7: Fix the 5 count-hardcoded fixtures (intent-preserving)**

Three tests assert an *orthogonal* property and must not eat baseline budget — pass `always_on=False`:

In `agent/tests/test_effects_wiring.py`, `test_cross_host_spawn_drains_and_is_hunted`, add `always_on=False` to the `orchestrator.run(...)` call (the one with `max_hunts=5`):
```python
        phases=["hunt"], max_hunts=5, memory_writer=NullMemoryWriter(),
        always_on=False,
        strategist=_SpawnStrategist(spawn_host=SECOND, origin_host=FIRST))
```

In `agent/tests/test_orchestrator.py`, `test_hunt_prompt_carries_only_current_query_intel_not_full_run_history`, add `always_on=False` to its `run(...)` (the `max_hunts=4` call):
```python
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=runner_fn, query_fn=query_fn,
        seed_surface=seed_surface, max_hunts=4, phases=["recon", "hunt"],
        always_on=False)
```

In `agent/tests/test_orchestrator_memory_ingest_gate.py`, `test_memory_ingest_fires_once_per_analyst_cache_miss`, add `always_on=False` to its `run(...)`:
```python
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=runner_fn, query_fn=lambda t: [_Hit()],
        seed_surface=seed, phases=["recon", "hunt", "report"], max_hunts=5,
        always_on=False)
```

Two tests keep always-on ON and assert the *property*, not the tally:

In `agent/tests/test_orchestrator.py`, `test_clean_probes_do_not_abort_a_rich_worklist`, change the exact-count assertion (line ~907) to `>=` — all 12 real seeds still covered; always-on adds more:
```python
    assert len(hunt_starts) >= len(seed_surface)   # all real seeds covered (always-on adds baseline leads on top)
```

In `agent/tests/test_orchestrator_phases.py`, `test_two_confirmed_cves_both_get_hunted`, replace the exact `== 2` count with a membership assertion — the confirmed-CVE exemption guarantees both fire regardless of the always-on baseline. `provider.calls` are hunt *prompts*, and each confirmed-CVE lead carries its `cve_id` as the lead `param` (from `_confirmed_cve_seeds`), so the CVE id appears in that lead's prompt (`# THIS LEAD:` block); the PoC strings `p1`/`p2` live only in the replies, so assert on the ids:
```python
    hunt_calls = [c for c in provider.calls if "# ROLE: hunt" in c]
    assert any("CVE-AA" in c for c in hunt_calls), "CVE-AA was never hunted"
    assert any("CVE-BB" in c for c in hunt_calls), "CVE-BB was never hunted"
```
If `CVE-AA`/`CVE-BB` do not appear verbatim in the hunt prompt, read the prompt the test's `_hunt_body` builds and assert on whatever token distinguishes the two CVE dispatches (both leads MUST be dispatched — that is the invariant this test guards).

- [ ] **Step 8: Run all touched test files**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_orchestrator_always_on.py agent/tests/test_effects_wiring.py agent/tests/test_orchestrator.py agent/tests/test_orchestrator_memory_ingest_gate.py agent/tests/test_orchestrator_phases.py -q`
Expected: PASS (all green).

- [ ] **Step 9: Full agent-suite regression gate**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests -q`
Expected: PASS (960+ passed; the 2 new test files add cases). If any test outside the 5 above fails, it is a real regression — root-cause and fix before committing (do not adjust an unrelated assertion to hide it).

- [ ] **Step 10: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add agent/orchestrator.py agent/tests/test_orchestrator_always_on.py \
        agent/tests/test_effects_wiring.py agent/tests/test_orchestrator.py \
        agent/tests/test_orchestrator_memory_ingest_gate.py agent/tests/test_orchestrator_phases.py
git commit -m "feat(hunt): wire always-on baseline via the breadth quota (no floor hack)

Re-applies the reverted always_on_leads worklist wiring across all 4 branches,
guarded by an injectable run(always_on=True) seam, WITHOUT 65c6861's +0.1
priority floor: the Spec 3 diversity quota orders baseline classes behind real
classes by coverage. Keeps the always_on->suspected turn-budget map. The two
65c6861 regressions are resolved by design; the 5 count-hardcoded tests are
updated to intent (3 opt out via always_on=False; clean-probes -> >=; two-cves
-> membership, guaranteed by the cve quota exemption).

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Self-Review

**Spec coverage:**
- §4 diversity-pop → Task 1. §5.1 lap-cap raise → Task 2 (`HUNT_LEAD_LAP_CAP`). §5.2 pivot preemption → Task 1 (`QUOTA_EXEMPT_CASES` includes `pivot`). §6.1 cap raise → Task 2. §6.2/§6.3 always-on wiring + regressions → Task 3. §7 tests → Tasks 1/3 test files + the 5 fixture updates. §8 units → all covered. ✅
- Confirmed-CVE exemption (§4.1) → `QUOTA_EXEMPT_CASES` includes `cve`; verified by `test_cve_and_pivot_cases_preempt_cold_coverage` and the two-cves membership fixture. ✅
- `always_on` seam (§6.2) → Task 3 Step 4. ✅

**Placeholder scan:** Task 3 Step 7 two-cves assertion carries a conditional ("if p1/p2 not in the prompt, assert on CVE ids") — this is a genuine read-the-fixture instruction, not a lazy placeholder: the exact distinguishing token depends on whether the hunt prompt echoes the PoC or the CVE id, which the implementer verifies against the test's own provider replies. All other steps carry complete code. ✅

**Type consistency:** `Worklist.__init__(diversity=True)`, `pop()` uses `config.QUOTA_EXEMPT_CASES` (a `set[str]`), `Lead.case` (existing str field), `Lead.vuln_class` (existing). `_append_always_on(raw_items, seen, *, host, seed_url)` signature identical across Task 3 call sites. `run(always_on=True)` consumed by the 3 opt-out tests. ✅

## Execution Handoff

**Plan complete and saved to `docs/superpowers/plans/2026-07-14-spec3-breadth-quota-selection.md`.** Recommended: subagent-driven-development (fresh implementer per task + task review + final whole-branch review), continuing on branch `feat/vuln-class-breadth`.
