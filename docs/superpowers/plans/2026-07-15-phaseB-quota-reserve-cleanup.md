# Phase B — quota reserve XSS fix + telemetry cleanup — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Fix the XSS 0/5 starvation at its verified root — `Worklist.pop` serves each vuln_class exactly once, so high-value classes with several good leads (xss's injectable `?q=` endpoints) get one coverage slot spent on a weak lead and never revisit the strong ones — by giving high-value classes multiple coverage slots (quota reserve); plus honest telemetry labels so the next run's miss report is unambiguous.

**Architecture:** PB1 is deterministic cleanup: fix the `_lead_outcome` `"budget_exhausted"` mislabel (it is the catch-all for hunted-but-no-candidate, not real budget exhaustion), teach the miss report to separate hunted-empty from never-hunted, and clear the Phase-A Minors + consolidate the two alias maps. PB2 is the XSS fix: `Worklist._served` becomes a per-class count with a per-class allowance (`HIGH_VALUE_CLASSES` get K>1 coverage slots), so xss's strong `?q=` leads are served, and a modest budget-cap bump gives the reserve room.

**Tech Stack:** Python 3, pytest. Run pytest from INSIDE the repo (`conftest.py` roots imports).

## Global Constraints

- Package rooting: imports `amaterasu.<sub>`; `python3 -m pytest agent/tests` and `eval/tests` from INSIDE the repo, no PYTHONPATH.
- Deterministic-code-first: every task here is pure code, NO LLM, NO new phase.
- `feedback_generic_over_juiceshop`: all changes are generic (`agent/`, `config`, `eval/miss_report`). No JS-specific logic. High-value classes are named by security value, not by Juice-Shop challenge list.
- width=1 stays the sequential regression anchor (untouched here; width=4 is a later, separate speed plan — NOT in Phase B).
- Never delete or weaken an existing test to make a change pass; if a label change breaks an assertion, update it to the new intended value.
- `Worklist.pop` diversity/quota semantics (pivots.py:72-107) and the `_served` structure are the core; keep `pop_wave` (pivots.py:109) working on top of whatever `pop` becomes.

---

### Task 1: honest `_lead_outcome` catch-all label (PB1a)

**Files:**
- Modify: `agent/orchestrator.py:328-340` (`_lead_outcome`)
- Test: `agent/tests/test_orchestrator.py` (find the existing `_lead_outcome`/hunt_verdict assertions; add one)

**Interfaces:**
- Produces: `_lead_outcome(...)` returns `("capped", "no_candidate")` for the hunted-but-nothing case (was `"budget_exhausted"`), and `("capped", "no_progress")` unchanged for the stalled case.

- [ ] **Step 1: Write the failing test**

```python
# in agent/tests/test_orchestrator.py
from amaterasu.agent.orchestrator import _lead_outcome

def test_lead_outcome_hunted_empty_is_no_candidate_not_budget():
    # hunted, no candidate, not stalled, not killed -> the catch-all must NOT
    # claim "budget_exhausted" (that mislabel fooled the miss diagnosis).
    outcome, cut = _lead_outcome({}, made_progress=False,
                                 cands_after=0, cands_before=0, no_progress=False)
    assert outcome == "capped"
    assert cut == "no_candidate"

def test_lead_outcome_no_progress_unchanged():
    outcome, cut = _lead_outcome({}, made_progress=False,
                                 cands_after=0, cands_before=0, no_progress=True)
    assert (outcome, cut) == ("capped", "no_progress")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -k lead_outcome -v`
Expected: `test_lead_outcome_hunted_empty_is_no_candidate_not_budget` FAILS (returns `"budget_exhausted"`).

- [ ] **Step 3: Write minimal implementation**

In `agent/orchestrator.py:340`, change the final return:

```python
    if no_progress:  # stalled without a candidate
        return ("capped", "no_progress")
    return ("capped", "no_candidate")   # hunted, produced nothing — NOT a budget event
```

- [ ] **Step 4: Run tests (unit + any assertion on the old string)**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -q`
Expected: PASS. If an existing test asserts `"budget_exhausted"` as a lead outcome, update it to `"no_candidate"` (the real meaning) and note it in the report. (The genuine budget-exhausted signal still exists at orchestrator.py:1387 for the run-level reason — do NOT touch that.)

- [ ] **Step 5: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_orchestrator.py
git commit -m "fix(hunt): _lead_outcome catch-all is no_candidate not budget_exhausted (PB1a)

The default return labeled every hunted-but-empty lead 'budget_exhausted',
which is a per-lead outcome not a budget event — it mislead the XSS miss
diagnosis. Rename to 'no_candidate'; the run-level budget_exhausted (1387)
is unchanged.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 2: miss report separates hunted-empty from never-hunted (PB1b)

**Files:**
- Modify: `eval/miss_report.py` (`categorize_misses`)
- Test: `eval/tests/test_miss_report.py`

**Interfaces:**
- Consumes: `hunt_verdict` events now carry `outcome` (`capped`/`confirmed`/`killed`) and `turns_used`.
- Produces: category set gains `hunted-empty` (a `capped` verdict with `turns_used` None/0 → the lead ran but returned nothing) distinct from `dispatched-no-candidate` (a real hunt with turns that found no candidate). `not-seen` unchanged. This makes the XSS story ("hunted the wrong lead, got nothing") legible.

- [ ] **Step 1: Write the failing test**

```python
# in eval/tests/test_miss_report.py
def test_hunted_empty_distinguished_from_no_candidate():
    ch = [{"name": "reflected-xss", "solved": False, "vuln_class": "xss"}]
    empty = [{"type": "hunt_verdict", "detail": {"vuln_class": "xss",
              "outcome": "capped", "turns_used": None}}]
    m = categorize_misses(events=empty, state={"surface": [{"vuln_class": "xss"}]},
                          challenges=ch)
    assert m[0]["category"] == "hunted-empty"

    real = [{"type": "hunt_verdict", "detail": {"vuln_class": "xss",
             "outcome": "capped", "turns_used": 5, "why_no_candidate": "sanitized"}}]
    m2 = categorize_misses(events=real, state={"surface": [{"vuln_class": "xss"}]},
                           challenges=ch)
    assert m2[0]["category"] == "dispatched-no-candidate"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest eval/tests/test_miss_report.py -k hunted_empty -v`
Expected: FAIL (both currently map to `dispatched-no-candidate`).

- [ ] **Step 3: Write minimal implementation**

In `eval/miss_report.py`, add `"hunted-empty"` to `CATEGORIES` (after `dispatched-no-candidate`), and in `categorize_misses`, in the verdict branch:

```python
        elif vc_verdicts:
            d = vc_verdicts[-1].get("detail", {})
            turns = d.get("turns_used")
            if not turns:   # None or 0 — the hunt ran but returned nothing usable
                cat, reason = "hunted-empty", (
                    "lead hunted but returned empty (likely a weak/wrong lead for "
                    "this class; a stronger param lead was never served)")
            else:
                reason = d.get("why_no_candidate") or d.get("reason") or "—"
                if d.get("payloads_tried"):
                    reason = f"{reason} (tried: {', '.join(d['payloads_tried'][:4])})"
                cat = "dispatched-no-candidate"
```

- [ ] **Step 4: Run tests**

Run: `python3 -m pytest eval/tests/test_miss_report.py -q`
Expected: PASS (existing + 1 new).

- [ ] **Step 5: Commit**

```bash
git add eval/miss_report.py eval/tests/test_miss_report.py
git commit -m "feat(eval): miss report distinguishes hunted-empty from no-candidate (PB1b)

A capped verdict with turns_used None/0 means the lead ran but returned nothing
(weak/wrong lead), which is the real XSS story — separate it from a real
dispatched-no-candidate so the next run's diagnosis is unambiguous.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 3: clear Phase-A Minors + consolidate alias maps (PB1c)

**Files:**
- Modify: `agent/vuln_catalog.py` (delete dead `_CanonicalClassesView`; make `_CANON_ALIASES` the single map)
- Modify: `agent/personas.py:18` (`_SKILL_ALIASES` — re-derive class-collapsing entries from `_CANON_ALIASES` so there is ONE source; keep the class→skill-dir entries that are NOT class-collapses)
- Modify: `agent/orchestrator.py` (`_verdict_reasoning` — drop the duplicate `turns_used` key)
- Modify: `eval/miss_report.py` (`categorize_misses` — use `[-1]` for the reject too, matching the verdict branch)
- Test: `agent/tests/test_vuln_class_canonical.py`, `agent/tests/test_personas.py`

**Interfaces:**
- Consumes: `normalize_vuln_class` / `_CANON_ALIASES` (Phase A).
- Produces: `personas.skill_dir_for` behavior unchanged (verified by existing tests); no dead code; single alias source.

- [ ] **Step 1: Write the failing test (guards the consolidation keeps skill resolution intact)**

```python
# in agent/tests/test_personas.py (or wherever skill_dir_for is tested)
from amaterasu.agent.personas import skill_dir_for
def test_class_collapsing_aliases_still_resolve_skill():
    # after consolidation these must still resolve the same skill dirs
    assert skill_dir_for("broken-access-control") == skill_dir_for("auth-bypass")
    assert skill_dir_for("rce-injection") == skill_dir_for("rce")
```

- [ ] **Step 2: Run to verify current state**

Run: `python3 -m pytest agent/tests/test_personas.py -k alias -v`
Expected: may PASS already (documents intent) — keep it as the guard for the refactor. Proceed to the edits; Step 4 re-runs.

- [ ] **Step 3: Make the edits**

- `agent/vuln_catalog.py`: delete the unused `class _CanonicalClassesView(frozenset): pass`.
- `agent/vuln_catalog.py`: keep `_CANON_ALIASES` as the single source.
- `agent/personas.py`: replace the hardcoded class-collapsing entries in `_SKILL_ALIASES` that duplicate `_CANON_ALIASES` values with a merge, e.g. at module load: for each `(variant, canon)` in `vuln_catalog._CANON_ALIASES`, ensure `skill_dir_for(variant)` resolves via `canon`. Concretely, have `skill_dir_for` call `normalize_vuln_class(vc)` FIRST, then look up the (now-canonical) token in the remaining class→skill-dir alias table. This removes the need to list `rce-injection`/`broken-access-control` in two places.
- `agent/orchestrator.py`: in `_verdict_reasoning`, remove the `"turns_used": (hres or {}).get("turns_used")` line (the emit dict already sets `turns_used` explicitly, so the splat duplicated it).
- `eval/miss_report.py`: change `vc_rejects[0]` to `vc_rejects[-1]` for consistency with the `vc_verdicts[-1]` selection.

- [ ] **Step 4: Run the touched suites**

Run: `python3 -m pytest agent/tests/test_personas.py agent/tests/test_vuln_class_canonical.py agent/tests/test_telemetry_reasoning.py eval/tests/test_miss_report.py -q`
Expected: PASS. Then full agent suite `python3 -m pytest agent/tests -q` → PASS (skill resolution unchanged).

- [ ] **Step 5: Commit**

```bash
git add agent/vuln_catalog.py agent/personas.py agent/orchestrator.py eval/miss_report.py \
        agent/tests/test_personas.py
git commit -m "refactor: clear Phase-A minors + single alias source (PB1c)

Delete dead _CanonicalClassesView; skill_dir_for normalizes first so the
class-collapsing aliases live only in _CANON_ALIASES (was two maps); drop the
duplicate turns_used key in _verdict_reasoning; miss-report reject uses [-1]
to match the verdict branch.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 4: high-value class quota reserve in `Worklist.pop` (PB2a — the XSS fix)

**Files:**
- Modify: `agent/config.py` (add `HIGH_VALUE_CLASSES` + `COVERAGE_SLOTS_HIGH_VALUE`)
- Modify: `agent/pivots.py:44-107` (`Worklist.__init__` `_served` set→count; `pop` allowance logic)
- Test: `agent/tests/test_worklist_diversity.py`

**Interfaces:**
- Consumes: `config.HIGH_VALUE_CLASSES: frozenset[str]`, `config.COVERAGE_SLOTS_HIGH_VALUE: int` (e.g. 3).
- Produces: `Worklist.pop` serves a high-value class up to `COVERAGE_SLOTS_HIGH_VALUE` times in the coverage phase (each time popping its next-best lead), other classes once, before falling to best-first depth. `pop_wave` unchanged in signature and still yields distinct classes per wave.

- [ ] **Step 1: Write the failing test**

```python
# in agent/tests/test_worklist_diversity.py
from amaterasu.agent import config
from amaterasu.agent.pivots import Worklist, Lead   # Lead ctor per existing tests

def _lead(url, vc, prio, param="", case="seed"):
    # match the project's Lead construction used elsewhere in this test file
    return Lead(url=url, host="h", param=param, vuln_class=vc, priority=prio,
                depth=0, case=case)

def test_high_value_class_gets_multiple_coverage_slots(monkeypatch):
    monkeypatch.setattr(config, "HIGH_VALUE_CLASSES", frozenset({"xss"}))
    monkeypatch.setattr(config, "COVERAGE_SLOTS_HIGH_VALUE", 3)
    seeds = [
        _lead("http://h/a?q=1", "xss", 1.0, param="q"),
        _lead("http://h/b?q=2", "xss", 2.0, param="q"),
        _lead("http://h/", "xss", 5.0),            # weak root xss
        _lead("http://h/login", "sqli", 1.5, param="email"),
    ]
    wl = Worklist(seeds, is_tested=lambda k: False, in_scope=lambda h: True)
    popped = []
    while (lead := wl.pop()) is not None:
        popped.append((lead.vuln_class, lead.url))
    xss_served = [p for p in popped if p[0] == "xss"]
    # all 3 xss leads served (strong ?q= first), not just one
    assert len(xss_served) == 3
    assert xss_served[0][1] == "http://h/a?q=1"   # best priority first

def test_non_high_value_class_served_once_in_coverage(monkeypatch):
    monkeypatch.setattr(config, "HIGH_VALUE_CLASSES", frozenset({"xss"}))
    monkeypatch.setattr(config, "COVERAGE_SLOTS_HIGH_VALUE", 3)
    seeds = [_lead("http://h/1", "csrf", 1.0), _lead("http://h/2", "csrf", 2.0),
             _lead("http://h/x?q=1", "xss", 3.0, param="q")]
    wl = Worklist(seeds, is_tested=lambda k: False, in_scope=lambda h: True)
    order = [wl.pop().vuln_class for _ in range(3)]
    # csrf (non-high-value) served once in coverage before its 2nd lead;
    # xss served in coverage too; then csrf's 2nd falls to depth LAST.
    assert order[:2].count("csrf") == 1 or order[0] != order[1]  # diversity preserved
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_worklist_diversity.py -k high_value -v`
Expected: FAIL (`config` has no `HIGH_VALUE_CLASSES`, and `pop` serves xss only once).

- [ ] **Step 3: Write minimal implementation**

In `agent/config.py`:

```python
# Classes whose good leads are worth more than one coverage slot: they commonly
# have several injectable endpoints (a param XSS, a body SQLi) and a single
# best-class-first slot lands on a weak root lead, starving the strong ?param=
# leads. Give them K coverage slots before depth. Named by security value, not
# by any target's challenge list.
HIGH_VALUE_CLASSES = frozenset({"xss", "sqli", "idor", "ssrf", "rce", "auth-bypass"})
COVERAGE_SLOTS_HIGH_VALUE = 3
```

In `agent/pivots.py`, `Worklist.__init__`: change `self._served: set[str] = set()` to a
count `self._served: dict[str, int] = {}`. Add a helper:

```python
    def _allowance(self, vc: str) -> int:
        return config.COVERAGE_SLOTS_HIGH_VALUE if vc in config.HIGH_VALUE_CLASSES else 1

    def _covered(self, vc: str) -> bool:
        return self._served.get(vc, 0) >= self._allowance(vc)
```

In `pop`, replace every `l.vuln_class not in self._served` test with `not
self._covered(l.vuln_class)`, and every `self._served.add(x)` with
`self._served[x] = self._served.get(x, 0) + 1`. The exempt/preemption branch keeps
incrementing the count the same way. Result: a high-value class stays
coverage-eligible until it has been served `_allowance` times, and each pop takes its
next-best (`min priority`) remaining lead.

- [ ] **Step 4: Run tests**

Run: `python3 -m pytest agent/tests/test_worklist_diversity.py agent/tests/test_pivots_wave.py -q`
Expected: PASS (new high-value cases + existing diversity/wave tests still green — `pop_wave` must keep returning distinct classes per wave). Then full agent suite green.

- [ ] **Step 5: Commit**

```bash
git add agent/config.py agent/pivots.py agent/tests/test_worklist_diversity.py
git commit -m "feat(hunt): high-value classes get K coverage slots not 1 (PB2a)

Worklist.pop served each class exactly once, so xss's single slot landed on a
weak root lead while its strong ?q= leads were never hunted (the verified XSS
0/5 root cause). _served becomes a per-class count; HIGH_VALUE_CLASSES get
COVERAGE_SLOTS_HIGH_VALUE(3) slots, each popping the next-best lead.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 5: give the reserve budget room (PB2b)

**Files:**
- Modify: `agent/config.py:93` (`HUNT_SURFACE_BUDGET_CAP`)
- Test: `agent/tests/test_hunt_budget.py`

**Interfaces:**
- Consumes: `compute_hunt_budget` (unchanged formula).
- Produces: a richer surface can run more leads so the high-value reserve is not immediately re-capped. Bump `HUNT_SURFACE_BUDGET_CAP` 40 → 64 (enough for ~20 classes + a 3-slot reserve on ~6 high-value classes + some depth, without doubling cost).

- [ ] **Step 1: Write the failing test**

```python
# in agent/tests/test_hunt_budget.py
from amaterasu.agent.config import compute_hunt_budget, HUNT_SURFACE_BUDGET_CAP

def test_surface_budget_cap_admits_reserve():
    assert HUNT_SURFACE_BUDGET_CAP == 64
    # a 228-lead surface is clamped to the cap, not the old 40
    assert compute_hunt_budget(None, live_hosts=1, surface_leads=228) == 64
```

- [ ] **Step 2: Run to verify it fails**

Run: `python3 -m pytest agent/tests/test_hunt_budget.py -k reserve -v`
Expected: FAIL (cap is 40).

- [ ] **Step 3: Implementation**

In `agent/config.py:93`, change `HUNT_SURFACE_BUDGET_CAP = 40` to `= 64` and update the inline comment to note it admits the high-value coverage reserve.

- [ ] **Step 4: Run tests**

Run: `python3 -m pytest agent/tests/test_hunt_budget.py agent/tests/test_config.py -q`
Expected: PASS. If another test hardcodes 40 as the cap, update it to 64.

- [ ] **Step 5: Commit**

```bash
git add agent/config.py agent/tests/test_hunt_budget.py
git commit -m "feat(hunt): raise surface budget cap 40->64 for the high-value reserve (PB2b)

40 units were consumed serving ~20 classes once + depth, leaving no room for the
new 3-slot high-value reserve to actually run. 64 admits the reserve without
doubling cost.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 6: full-suite regression gate + diagnosis re-check

**Files:** none (verification).

- [ ] **Step 1: Full suite**

Run: `python3 -m pytest agent/tests eval/tests -q`
Expected: PASS (all green).

- [ ] **Step 2: Re-run the miss categorizer on the OLD events to confirm the label fix**

Run the Task-6-of-Phase-A snippet again (see `docs/superpowers/plans/2026-07-15-phaseA-*` Task 6) and confirm the XSS rows now read `hunted-empty` (not the misleading `dispatched-no-candidate`/`budget_exhausted`). This validates PB1 end-to-end on real data with no paid run.

- [ ] **Step 3: Hand off**

Phase B complete. The single paid Tier-B eval (deferred per the user) validates PB2's XSS gain + PB1's honest telemetry together. width=4 (speed-only) and the recon garbage-lead filter (ffuf help parsed as endpoints) are separate follow-up plans.

---

## Self-Review

**Spec/diagnosis coverage:** XSS root (pop serves each class once) → Task 4 quota reserve + Task 5 budget room. Telemetry mislabel → Task 1. Miss-report hunted-empty vs no-candidate → Task 2. Phase-A Minors + N1 two-alias-maps → Task 3. ✅

**Placeholder scan:** No TBD/"handle edge cases". Task 4's test notes "match the project's Lead construction used elsewhere in this test file" — the implementer must read the existing `test_worklist_diversity.py` for the real `Lead`/seed helper; that is a concrete instruction (the file exists), not a placeholder. ✅

**Type consistency:** `_served: dict[str,int]` used consistently in `_allowance`/`_covered`/`pop`. `HIGH_VALUE_CLASSES: frozenset[str]`, `COVERAGE_SLOTS_HIGH_VALUE: int` referenced identically in config + pop + tests. `_lead_outcome` return `("capped","no_candidate")` matches Task 2's expectation that `outcome=="capped"` + `turns_used` drives the miss category. ✅

## Execution Handoff

**Plan complete, saved to `docs/superpowers/plans/2026-07-15-phaseB-quota-reserve-cleanup.md`.** Subagent-driven, continuing the same flow. width=4 is intentionally NOT in this plan (speed-only, does not move the score).
