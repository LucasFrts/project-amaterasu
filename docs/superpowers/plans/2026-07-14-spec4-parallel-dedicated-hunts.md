# Spec 4 — Parallel Dedicated Hunts + LLM Director Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Run the hunt as N concurrent dedicated per-class sub-agents (a wave of the Spec-3 worklist) and add a bounded LLM director (the Strategist elevated) that steers the next wave from findings + memory + theory — cutting wall-time while keeping deterministic dispatch and fail-closed safety.

**Architecture:** Two tiers. Tier 1 (deterministic, code): a wave loop pops up to `W` distinct-class leads, precomputes their analyst intel on the main thread, fans out ONLY the blocking `run_hunt` (`provider.complete`) call across a thread pool as PURE workers, then merges every result on the main thread in wave order (no lock). Tier 2 (bounded LLM): after each wave, `strategist.direct_wave` returns a `WavePlan` the deterministic `apply_wave_plan` translates into worklist effects (reprioritize / spawn / author-lead / deepen), bounded by `DIRECTOR_BUDGET`, degrading to pure Spec-3 order on exhaustion. width-1 + director-off is byte-equivalent to today's sequential hunt.

**Tech Stack:** Python 3.10, `concurrent.futures.ThreadPoolExecutor`, pytest. Package `amaterasu` (tests run from INSIDE the repo: `cd amaterasu && python3 -m pytest agent/tests`).

## Global Constraints

- **Deterministic-first.** Dispatch, wave selection, merge, budget accounting, scope gate are all code. The ONLY added LLM judgment is the bounded `direct_wave`, which degrades to pure worklist order on budget exhaustion.
- **width-1 ≡ sequential (byte-equivalent).** The regression anchor. width>1 relaxes ONLY within-wave probe visibility (leads in the same wave snapshot `probe_memory` at wave start) — documented, not a correctness change.
- **Pure workers, no lock.** A worker calls `run_hunt` and returns its result; it NEVER mutates shared `sd`. All `sd` mutation and all further LLM phases (validate, consult) happen on the main thread, in wave order.
- **`--mock` / no strategist → zero director calls** → pure Spec-3 order. Keeps `--mock` deterministic at $0.
- **Fail-closed safety unchanged.** Scope gate (`Worklist.push` / `pending.add`), ROE, post-PoC audit untouched. Every director-spawned/authored lead goes through the same scope-gated push.
- **Spec-3 selection consumed as-is.** No change to diversity-pop, quota, always-on baseline, caps.
- **Spec 4 = the seam, not the payload.** The `dedicated` / `skill_budget` hook ships wired to today's `SKILL_BUDGET_CHARS = 6000` loader — ZERO skill-injection behavior change. Spec 5 fills it.
- **Config exact values:** `HUNT_WAVE_WIDTH = 4`; `DIRECTOR_BUDGET = max(1, ceil(len(hosts)/3))`; `HUNT_WAVE_CAP = 12` (per-host wave ceiling). `NO_PROGRESS_CAP = 5`, `HUNT_LAP_MAX_TURNS = 10`, `HUNT_LEAD_LAP_CAP = 10` already exist.
- **Tests run FOREGROUND; commit before returning; stage explicit paths only (never `git add -A`)** — the tree has pre-existing untracked strays (eval/results, scratch-*.log, stripchat.com/).

## File Structure

- `agent/wave.py` — NEW: `run_wave(leads, hunt_one, *, width)` thread-pool executor, input-order-aligned results. (Task 1)
- `agent/pivots.py` — MODIFY `Worklist`: add `pop_wave(width)`. (Task 2)
- `agent/personas.py` — MODIFY `load_skill`, `build_context`: thread `budget` / `dedicated` / `skill_budget`. (Task 3)
- `agent/dispatch.py` — MODIFY `run_agent`: thread `dedicated`, `skill_budget`. (Task 3)
- `agent/orchestrator.py` — MODIFY: `_dedup_seen` helper + `unhunted` fix (Task 4); extract `_hunt_one_lead` (Task 5); extract `_process_hunt_result` (Task 6); wave-loop wiring + director wiring (Tasks 7, 8).
- `agent/strategist.py` — MODIFY: add `direct_wave` + a director budget counter. (Task 8)
- `agent/strategist_effects.py` — MODIFY: add `apply_wave_plan`. (Task 8)
- `agent/config.py` — MODIFY: `HUNT_WAVE_WIDTH`, `DIRECTOR_BUDGET` helper, `HUNT_WAVE_CAP`. (Tasks 7, 8)
- Tests: `agent/tests/test_wave.py` (T1), `agent/tests/test_pivots_wave.py` (T2), `agent/tests/test_personas_seam.py` (T3), `agent/tests/test_orchestrator_dedup.py` (T4), `agent/tests/test_strategist_director.py` (T8); existing `agent/tests` suite is the regression gate for T5/T6/T7.

---

### Task 1: Wave executor (`agent/wave.py`)

**Files:**
- Create: `agent/wave.py`
- Test: `agent/tests/test_wave.py`

**Interfaces:**
- Produces: `run_wave(leads: list, hunt_one: Callable[[Any], Any], *, width: int) -> list[tuple[Any, Any]]` — returns `[(lead, result_or_None), ...]` aligned to input order.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_wave.py`:

```python
"""Spec 4 Task 1 — parallel wave executor: input-order-aligned, exception-isolating."""
import threading

from amaterasu.agent import wave as wave_mod


def test_width1_runs_inline_in_order():
    seen = []
    out = wave_mod.run_wave([1, 2, 3], lambda x: seen.append(x) or x * 10, width=1)
    assert seen == [1, 2, 3]                     # inline, in order
    assert out == [(1, 10), (2, 20), (3, 30)]


def test_widthN_results_aligned_to_input_order_despite_reordered_completion():
    # Force lead 0 to finish LAST: it waits on an event that lead 2 sets. Results must
    # still come back aligned to INPUT order (0,1,2), not completion order.
    ev = threading.Event()
    def hunt_one(x):
        if x == 0:
            ev.wait(timeout=5)
        if x == 2:
            ev.set()
        return x * 10
    out = wave_mod.run_wave([0, 1, 2], hunt_one, width=3)
    assert out == [(0, 0), (1, 10), (2, 20)]


def test_worker_exception_isolates_to_its_slot():
    def hunt_one(x):
        if x == 2:
            raise RuntimeError("boom")
        return x * 10
    out = wave_mod.run_wave([1, 2, 3], hunt_one, width=3)
    assert out == [(1, 10), (2, None), (3, 30)]  # bad slot -> None, neighbors intact


def test_empty_leads_returns_empty():
    assert wave_mod.run_wave([], lambda x: x, width=4) == []
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_wave.py -q`
Expected: FAIL — `ModuleNotFoundError: No module named 'amaterasu.agent.wave'`.

- [ ] **Step 3: Write the implementation**

Create `agent/wave.py`:

```python
"""Parallel wave executor for the hunt loop. The hunt call (`run_hunt` ->
`provider.complete`) is a blocking, I/O-bound request, so a wave of distinct-class
leads runs concurrently on a thread pool. Results are returned ALIGNED TO INPUT
ORDER so the caller merges deterministically regardless of completion order. A worker
that raises yields `None` for its slot — one bad lead never aborts the wave.

width<=1 runs inline (identical to the sequential path — the byte-equivalence anchor).
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable


def run_wave(leads: list, hunt_one: Callable[[Any], Any], *,
             width: int) -> list[tuple[Any, Any]]:
    if not leads:
        return []
    if width <= 1 or len(leads) == 1:
        out: list[tuple[Any, Any]] = []
        for lead in leads:
            try:
                out.append((lead, hunt_one(lead)))
            except Exception:
                out.append((lead, None))
        return out

    results: list[tuple[Any, Any] | None] = [None] * len(leads)

    def _call(i: int, lead: Any):
        try:
            return i, lead, hunt_one(lead)
        except Exception:
            return i, lead, None

    with ThreadPoolExecutor(max_workers=width) as ex:
        futs = [ex.submit(_call, i, lead) for i, lead in enumerate(leads)]
        for f in futs:
            i, lead, res = f.result()
            results[i] = (lead, res)
    return results  # type: ignore[return-value]
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_wave.py -q`
Expected: PASS (4 passed).

- [ ] **Step 5: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add agent/wave.py agent/tests/test_wave.py
git commit -m "feat(hunt): parallel wave executor (input-order-aligned, fault-isolating)

run_wave fans out the blocking run_hunt call across a thread pool but returns
results aligned to input order, so the caller merges deterministically regardless
of completion order. width<=1 runs inline (sequential byte-equivalence anchor); a
worker exception isolates to its slot.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 2: `Worklist.pop_wave(width)` — distinct-class wave pop

**Files:**
- Modify: `agent/pivots.py` (`Worklist`)
- Test: `agent/tests/test_pivots_wave.py`

**Interfaces:**
- Consumes: existing `Worklist.pop()`, `Worklist.key()`, `Worklist._heap`, `Worklist._queued`.
- Produces: `Worklist.pop_wave(self, width: int) -> list[Lead]` — up to `width` leads of DISTINCT `vuln_class`, using `pop()`'s diversity/quota discipline; fewer when the worklist can't supply that many distinct classes.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_pivots_wave.py`:

```python
"""Spec 4 Task 2 — pop_wave: distinct-class leads per wave, diversity preserved."""
from amaterasu.agent import pivots as pv


def _wl(classes):
    seeds = [pv.make_lead(url=f"http://h/{i}", host="h", vuln_class=c, case="suspected")
             for i, c in enumerate(classes)]
    return pv.Worklist(seeds, is_tested=lambda k: False, in_scope=lambda h: True)


def test_pop_wave_returns_distinct_classes():
    wl = _wl(["sqli", "xss", "sqli", "idor"])
    wave = wl.pop_wave(3)
    assert len(wave) == 3
    assert len({l.vuln_class for l in wave}) == 3      # all distinct
    assert {l.vuln_class for l in wave} == {"sqli", "xss", "idor"}


def test_deferred_same_class_lead_still_servable_next_pop():
    wl = _wl(["sqli", "sqli"])
    wave = wl.pop_wave(3)
    assert [l.vuln_class for l in wave] == ["sqli"]     # only one sqli in a wave
    assert len(wl) == 1                                  # the second sqli remains
    nxt = wl.pop()
    assert nxt is not None and nxt.vuln_class == "sqli"  # not lost


def test_pop_wave_width1_matches_single_pop():
    wl = _wl(["sqli", "xss"])
    wave = wl.pop_wave(1)
    assert len(wave) == 1


def test_pop_wave_empty_worklist():
    wl = _wl([])
    assert wl.pop_wave(4) == []
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_pivots_wave.py -q`
Expected: FAIL — `AttributeError: 'Worklist' object has no attribute 'pop_wave'`.

- [ ] **Step 3: Write the implementation**

In `agent/pivots.py`, add this method to `Worklist` (right after `pop`, before `__len__`):

```python
    def pop_wave(self, width: int) -> list["Lead"]:
        """Pop up to `width` leads of DISTINCT vuln_class for one parallel wave, using
        the same diversity/quota discipline as pop(). Same-class leads encountered
        while filling a wave are deferred (re-queued) so a later pop still serves them.
        Returns fewer than `width` when the worklist can't supply that many distinct
        classes. Never returns two leads of the same class in one wave."""
        wave: list[Lead] = []
        seen_classes: set[str] = set()
        deferred: list[Lead] = []
        while len(wave) < max(1, width):
            lead = self.pop()
            if lead is None:
                break
            vc = lead.vuln_class or ""
            if vc in seen_classes:
                deferred.append(lead)      # same class this wave — serve it later
                continue
            seen_classes.add(vc)
            wave.append(lead)
        for lead in deferred:
            heapq.heappush(self._heap, lead)   # key already in _queued; direct re-push
        return wave
```

Note: `pop()` never removes the key from `self._queued`, so re-pushing via `self.push`
would be rejected as a duplicate — the deferred leads are pushed directly onto
`self._heap` (they were already dedup-admitted when first queued).

- [ ] **Step 4: Run test to verify it passes**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_pivots_wave.py agent/tests/test_pivots.py -q`
Expected: PASS (new file + existing pivots suite green).

- [ ] **Step 5: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add agent/pivots.py agent/tests/test_pivots_wave.py
git commit -m "feat(hunt): Worklist.pop_wave — distinct-class leads per parallel wave

Pop up to width leads of distinct vuln_class using pop()'s diversity/quota
discipline; same-class leads are deferred (re-queued) not lost. This is the
breadth-preserving selection for a parallel wave.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 3: Dedicated-skill seam (ship no-op; Spec 5 fills it)

**Files:**
- Modify: `agent/personas.py` (`load_skill`, `build_context`)
- Modify: `agent/dispatch.py` (`run_agent`)
- Test: `agent/tests/test_personas_seam.py`

**Interfaces:**
- Produces: `load_skill(name, *, budget=None)`; `build_context(role, vuln_class=None, *, dedicated=False, skill_budget=None)`; `run_agent(..., dedicated=False, skill_budget=None)`.
- Behavior: `dedicated=False, skill_budget=None` (the defaults) → byte-identical to today (`SKILL_BUDGET_CHARS = 6000` head-cut). A non-None `skill_budget` overrides the cut length. `dedicated` is threaded + available to Spec 5; it does NOT change the budget in Spec 4.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_personas_seam.py`:

```python
"""Spec 4 Task 3 — dedicated/skill_budget seam is threaded but behavior-neutral."""
from amaterasu.agent import personas as p
from amaterasu.agent.config import SKILL_BUDGET_CHARS


def test_load_skill_default_budget_unchanged():
    # A real skill dir must exist; use one the catalog resolves.
    name = p.skill_dir_for("sqli")
    assert name is not None
    default = p.load_skill(name)
    assert default == p.load_skill(name, budget=None)          # None == default
    assert len(default) <= SKILL_BUDGET_CHARS


def test_load_skill_explicit_budget_overrides_cut():
    name = p.skill_dir_for("sqli")
    small = p.load_skill(name, budget=100)
    assert len(small) <= 100
    big = p.load_skill(name, budget=SKILL_BUDGET_CHARS * 4)
    assert len(big) >= len(small)                              # larger budget -> >= text


def test_build_context_dedicated_default_is_todays_context():
    base = p.build_context("hunt", "sqli")
    threaded = p.build_context("hunt", "sqli", dedicated=False, skill_budget=None)
    assert threaded == base                                    # no behavior change
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_personas_seam.py -q`
Expected: FAIL — `TypeError: load_skill() got an unexpected keyword argument 'budget'`.

- [ ] **Step 3: Implement — `personas.load_skill` + `build_context`**

In `agent/personas.py`, replace `load_skill`:

```python
@lru_cache(maxsize=None)
def load_skill(name: str, *, budget: int | None = None) -> str:
    p = Path(SKILLS_DIR) / name / "SKILL.md"
    if not p.exists():
        return ""
    cut = SKILL_BUDGET_CHARS if budget is None else budget
    return _strip_frontmatter(p.read_text(encoding="utf-8"))[:cut]
```

Change `build_context`'s signature to:

```python
def build_context(role: str, vuln_class=None, *, dedicated: bool = False,
                  skill_budget: int | None = None) -> str:
```

Then thread `skill_budget` into EVERY `load_skill(<name>)` call inside `build_context`
(the calls that render the inline skill text): change each `load_skill(name)` to
`load_skill(name, budget=skill_budget)`. `dedicated` is accepted and available to Spec
5; in Spec 4 it does not alter the budget. Leave all other logic unchanged.

- [ ] **Step 4: Implement — `dispatch.run_agent` threading**

In `agent/dispatch.py`, change `run_agent`'s signature to add the two kwargs and pass
them into `build_context`:

```python
def run_agent(role: str, body: str, in_scope: list[str], *, provider,
              model: str = DEFAULT_MODEL, max_turns: int = 40,
              timeout: int = HUNT_TIMEOUT, vuln_class=None, thinking=None,
              tools_on: bool = False, dedicated: bool = False,
              skill_budget: int | None = None) -> dict:
    context = build_context(role, vuln_class, dedicated=dedicated,
                            skill_budget=skill_budget)
    prompt = ((context + "\n\n") if context else "") + \
        build_roe(in_scope) + "\n# ROLE: " + role + "\n" + body
    text = provider.complete(prompt, model=model, max_turns=max_turns,
                             timeout=timeout, tools_on=tools_on, thinking=thinking)
    return {"role": role, "raw": text, "data": extract_json(text)}
```

- [ ] **Step 5: Run tests**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_personas_seam.py agent/tests/test_personas.py agent/tests/test_dispatch.py -q`
Expected: PASS (new seam test + existing personas/dispatch suites green — behavior neutral). If `test_dispatch.py` does not exist, run `agent/tests/test_personas.py` only plus the seam test.

- [ ] **Step 6: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add agent/personas.py agent/dispatch.py agent/tests/test_personas_seam.py
git commit -m "feat(hunt): thread dedicated/skill_budget seam (Spec 5 payload hook)

load_skill/build_context/run_agent now accept dedicated + skill_budget. Defaults
(False/None) are byte-identical to today's 6000-char head-cut — zero behavior
change. Spec 5 fills the hook with a section-aware loader + dedicated budget for
single-class agents.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 4: Folded Spec-3 minors — `_dedup_seen` helper + `unhunted` fix

**Files:**
- Modify: `agent/orchestrator.py` (worklist-build region ~885-927)
- Test: `agent/tests/test_orchestrator_dedup.py`

**Interfaces:**
- Produces: module-level `_dedup_seen(raw_items) -> set[tuple[str, str, str]]`.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_orchestrator_dedup.py`:

```python
"""Spec 4 Task 4 — folded Spec-3 minors: _dedup_seen helper + unhunted excludes always_on."""
from amaterasu.agent import orchestrator as orch


def test_dedup_seen_keys_url_param_vulnclass():
    items = [
        {"url": "http://h/a", "param": "q", "vuln_class": "sqli"},
        {"url": "http://h/a", "param": "q", "vuln_class": "sqli"},   # dup
        {"url": "http://h/b", "param": "", "vuln_class": "xss"},
    ]
    seen = orch._dedup_seen(items)
    assert seen == {("http://h/a", "q", "sqli"), ("http://h/b", "", "xss")}


def test_dedup_seen_tolerates_missing_fields():
    assert orch._dedup_seen([{}]) == {("", "", "")}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_orchestrator_dedup.py -q`
Expected: FAIL — `AttributeError: module 'amaterasu.agent.orchestrator' has no attribute '_dedup_seen'`.

- [ ] **Step 3: Add the helper**

In `agent/orchestrator.py`, add module-level (near the other small helpers, above the `run` function):

```python
def _dedup_seen(raw_items) -> set[tuple[str, str, str]]:
    """The (url, param, vuln_class) key set the worklist uses to dedup leads."""
    return {(r.get("url", ""), r.get("param", ""), r.get("vuln_class", ""))
            for r in raw_items}
```

- [ ] **Step 4: Replace the 4 duplicated recomputes + fix `unhunted`**

In the worklist-build region (currently ~885-922), replace EACH of the four inline
comprehensions of the form:

```python
            _seen = {(r.get("url", ""), r.get("param", ""), r.get("vuln_class", ""))
                     for r in raw_items}
```

with:

```python
            _seen = _dedup_seen(raw_items)
```

(There are four occurrences: in the `if seeded` branch and the three `if always_on`
sub-branches. The `for s in suspected` loop that reads/updates `_seen` is unchanged.)

Then fix the `unhunted` tally (currently ~927):

```python
        if hunts >= max_hunts:
            unhunted += sum(1 for r in raw_items
                            if r.get("case") not in ("root", "always_on"))
            continue
```

- [ ] **Step 5: Run tests**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_orchestrator_dedup.py agent/tests -q -k "orchestrator or effects or hunt"`
Expected: PASS (new test + the orchestrator/effects/hunt regression subset green — the refactor is behavior-preserving).

- [ ] **Step 6: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add agent/orchestrator.py agent/tests/test_orchestrator_dedup.py
git commit -m "refactor(hunt): fold _seen dedup helper + exclude always_on from unhunted

Spec-3 final-review minors: the (url,param,vuln_class) _seen recompute was
duplicated 4x across the worklist-build branches -> one _dedup_seen helper; the
unhunted tally now excludes always_on baseline leads (they are speculative
coverage, not real starved surface) so session_end reporting is honest.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 5: Extract `_hunt_one_lead` (the pure, parallelizable worker)

This is a **behavior-preserving extraction**. It pulls exactly the `run_hunt(...)` call
(currently ~1022-1038) out of the inner loop into a function of its inputs, so a wave
can call it concurrently. The `_on_lap` callback becomes an INJECTED argument (so the
wave loop can pass a worker-local one for width>1 and the sd-bound one for width-1).

**Files:**
- Modify: `agent/orchestrator.py` (extract from the inner hunt loop)
- Test: existing `agent/tests` suite is the regression gate (pure extraction).

**Interfaces:**
- Produces (module-level or nested helper, callable from the loop):
  `_hunt_one_lead(item, *, on_lap, resumed, host_mem, session, briefing, in_scope, provider, model, max_turns, thinking, compaction) -> dict` — returns the `run_hunt` result (`{"role","raw","data","turns_used"}`). It calls ONLY `run_hunt`; it does NOT touch `sd`, `worklist`, `elog`, or the validate/consult path.

- [ ] **Step 1: Extract the function**

Add a module-level helper (above `run`):

```python
def _hunt_one_lead(item, *, on_lap, resumed, host_mem, session, briefing,
                   in_scope, provider, model, max_turns, thinking, compaction) -> dict:
    """Run ONE lead's hunt (the blocking run_hunt lap-chain) and return its result.
    Pure w.r.t. shared state: no sd/worklist/elog mutation, no validate/consult — the
    main thread does all of that after the wave. This is the unit a wave runs in
    parallel. `on_lap` is injected: the sd-bound callback for width-1 (crash-durable,
    behavior-identical), a worker-local counter for width>1 (no shared-state read)."""
    return run_hunt(
        lambda carry, _r=resumed: _hunt_body(
            item, carry=(carry if carry is not None else _r),
            allow_continue=compaction, probe_memory=host_mem,
            session=session, briefing=briefing),
        in_scope, provider=provider, model=model, max_turns=max_turns,
        lap_turns=HUNT_LAP_MAX_TURNS, compaction=compaction,
        vuln_class=item.get("vuln_class"), on_lap=on_lap, thinking=thinking)
```

- [ ] **Step 2: Call it from the current inner loop (still sequential)**

In the inner hunt loop, replace the existing `hres = run_hunt(lambda carry ...: ...)`
call (~1022-1038) with a call to `_hunt_one_lead`, passing the EXISTING `_on_lap`
closure (unchanged) as `on_lap`, and the same `model`/`max_turns`/`thinking` the
current call computes:

```python
            hres = _hunt_one_lead(
                item, on_lap=_on_lap, resumed=resumed, host_mem=host_mem,
                session=session,
                briefing=(strategist.current_briefing() if strategist else ""),
                in_scope=in_scope, provider=provider,
                model=pick("hunt", case=item.get("case"), seed=item.get("seed")),
                max_turns=hunt_max_turns(
                    case=("suspected" if item.get("case") == "always_on"
                          else item.get("case")),
                    seed=item.get("seed")),
                thinking=think("hunt", case=item.get("case"), seed=item.get("seed")),
                compaction=compaction)
```

This is a pure move — the loop still runs one lead at a time with the identical
`_on_lap`, so behavior is unchanged.

- [ ] **Step 3: Run the regression gate**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests -q`
Expected: PASS (full agent suite green — the extraction is behavior-preserving; the
existing orchestrator/effects/hunt tests are the characterization gate).

- [ ] **Step 4: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add agent/orchestrator.py
git commit -m "refactor(hunt): extract _hunt_one_lead — the pure parallelizable worker

Pull the run_hunt lap-chain out of the inner loop into a function of its inputs,
with on_lap injected. No sd/worklist/validate/consult inside — the main thread owns
all of that. Still called sequentially with the existing sd-bound _on_lap, so
behavior is unchanged (full agent suite green). Sets up the wave fan-out (Task 7).

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 6: Extract `_process_hunt_result` (the main-thread merge/validate/consult/pivots)

Another **behavior-preserving extraction**. It pulls the entire post-`run_hunt` block
(currently ~1039-1188: verdict → evidence gate → candidate/hypothesis → validate →
forced-consult → pivots → no-progress → hunt_verdict → mem_drain → reflect) into a
function so the wave loop can call it per-result on the main thread, in wave order.

**Files:**
- Modify: `agent/orchestrator.py`
- Test: existing `agent/tests` suite is the regression gate.

**Interfaces:**
- Produces: `_process_hunt_result(hres, *, item, key, lk, cands_before, probes_before, fresh_intel, sd, sub, worklist, gate, in_scope, phases, provider, pick, think, elog, apex, ledger, heavy, consult_shadow, session, strategist, no_progress, iv_ids, iv_send_fn) -> int` — performs all sd/worklist mutation + validate/consult exactly as today; returns the updated `no_progress` counter. (Package the many closures as they are today — the point is a faithful move, not a redesign. If the parameter list is unwieldy, define it as a nested function inside `run` that closes over the loop-invariant locals — `sd, sub, worklist, gate, in_scope, phases, provider, pick, think, elog, apex, ledger, heavy, consult_shadow, session, strategist, iv_ids, iv_send_fn` — and takes only `(hres, item, key, lk, cands_before, probes_before, fresh_intel, no_progress)`. Prefer the nested-function form.)

- [ ] **Step 1: Move the block into a nested function**

Inside `run`, define a nested `def _process_hunt_result(hres, item, key, lk,
cands_before, probes_before, fresh_intel, no_progress):` that closes over the
loop-invariant locals listed above, and move the CURRENT post-`run_hunt` body
(everything from `data = hres["data"]` through the final `_reflect(...)` and the
`if no_progress >= NO_PROGRESS_CAP:` handling) into it verbatim. Return the
`no_progress` value the block computes. The block's early `continue` statements (dead
lead, consult) become `return no_progress` (dead lead: return unchanged; the wave loop
does not `continue` a Python loop across results — each result is processed fully).

Note the ONE control-flow translation: the current block uses `continue` (to skip to
the next inner-loop iteration) in two places — the killed/dead-lead path (~1061) and
after enqueuing a hypothesis. Inside the extracted function these become `return
no_progress` (killed/dead lead ends processing for THAT result) and the hypothesis
`continue` stays a `continue` because it is inside the `for cand in cands:` loop, which
is fully contained in the moved block. Do not change any other logic.

- [ ] **Step 2: Call it from the current (still sequential) inner loop**

Replace the moved block at the call site with:

```python
            no_progress = _process_hunt_result(
                hres, item, key, lk, cands_before, probes_before, fresh_intel,
                no_progress)
            if no_progress >= NO_PROGRESS_CAP:
                <whatever the current post-cap handling is — keep it verbatim>
```

(If the `if no_progress >= NO_PROGRESS_CAP:` break/handling was inside the moved block,
keep it inside and have the function signal termination — but prefer leaving the
break in the loop and returning `no_progress` so the loop keeps ownership of `break`.)

- [ ] **Step 3: Run the regression gate**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests -q`
Expected: PASS (full agent suite green — behavior-preserving move).

- [ ] **Step 4: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add agent/orchestrator.py
git commit -m "refactor(hunt): extract _process_hunt_result — main-thread post-hunt merge

Move the entire post-run_hunt block (verdict/evidence/candidate/validate/forced-
consult/pivots/no-progress/reflect) into a nested function so a wave can call it
per-result on the main thread in wave order. Still called sequentially per lead;
behavior unchanged (full agent suite green). Enables the wave loop (Task 7).

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 7: Wire the wave loop (parallel fan-out)

Replace the inner `while hunts < max_hunts: lead = worklist.pop() ...` with a wave
loop: pop a distinct-class wave, precompute analyst intel main-thread, fan out
`_hunt_one_lead` via `wave.run_wave`, then `_process_hunt_result` each result in wave
order. `HUNT_WAVE_WIDTH` controls concurrency; width-1 is byte-equivalent.

**Files:**
- Modify: `agent/orchestrator.py` (inner hunt loop), `agent/config.py`
- Test: existing `agent/tests` suite (regression); add one wave-loop determinism test.

**Interfaces:**
- Consumes: `wave.run_wave` (T1), `Worklist.pop_wave` (T2), `_hunt_one_lead` (T5), `_process_hunt_result` (T6).
- Config: `HUNT_WAVE_WIDTH = 4`.

- [ ] **Step 1: Add config + import**

In `agent/config.py` (near the other `HUNT_*` constants ~91-180):

```python
HUNT_WAVE_WIDTH = 4    # dedicated per-class sub-agents run concurrently per wave
```

In `agent/orchestrator.py`, import the wave module and constant:

```python
from amaterasu.agent import wave as wave_mod
from amaterasu.agent.config import HUNT_WAVE_WIDTH   # add to the existing config import
```

- [ ] **Step 2: Replace the inner loop with the wave loop**

Replace the current inner `while hunts < max_hunts:` block with:

```python
        while hunts < max_hunts:
            wave = worklist.pop_wave(min(HUNT_WAVE_WIDTH, max_hunts - hunts))
            if not wave:
                break
            # MAIN THREAD: prepare each lead (analyst intel, carry, on_lap, snapshots).
            prepared = []
            for lead in wave:
                item = {"url": lead.url, "host": lead.host, "param": lead.param,
                        "vuln_class": lead.vuln_class, "seed": lead.seed, "case": lead.case,
                        "app": (sd.state.get("fingerprint", {}).get("server", {}) or {})
                               .get("title", "")}
                key = worklist.key(lead)
                if sd.is_tested(key) or "hunt" not in phases:
                    continue
                _set_phase("analyst")
                tech = " ".join(sub.get("tech", []))
                ac_key = (sub["host"], item.get("vuln_class", ""))
                fresh_intel = analyst_cache.get(ac_key)
                if fresh_intel is None:
                    fresh_intel = analyst_mod.analyze(
                        f"{item.get('vuln_class','')} {tech}".strip(), query_fn=query_fn)
                    analyst_cache[ac_key] = fresh_intel
                    if memory_writer is not None and fresh_intel:
                        from amaterasu.agent.memory.intel_ingest import intel_records
                        memory_writer.store.add(
                            intel_records(sub["host"], item.get("vuln_class", ""), fresh_intel))
                cands_before = len(sd.state.get("candidates", []))
                probes_before = len(sd.state.get("probe_memory", []))
                resumed = _resume_carry(sd, key)
                host_mem = sd.state.get("probe_memory", [])
                # on_lap: sd-bound for width-1 (crash-durable, byte-identical), worker-
                # local counter for width>1 (no shared-sd read under concurrency).
                if HUNT_WAVE_WIDTH <= 1:
                    stalls = {"n": 0}
                    def _on_lap(carry, i, _lk=key, _cb=cands_before, _st=stalls):
                        _persist_inflight(sd, lead_key=_lk, carry=carry, lap=i)
                        if _last_lap_made_progress(sd, _cb):
                            _st["n"] = 0
                            return True
                        _st["n"] += 1
                        return _st["n"] < NO_PROGRESS_CAP
                else:
                    _st = {"n": 0}
                    def _on_lap(carry, i, _st=_st):
                        _st["n"] += 1
                        return _st["n"] < NO_PROGRESS_CAP
                prepared.append({
                    "lead": lead, "item": item, "key": key,
                    "fresh_intel": fresh_intel, "resumed": resumed, "host_mem": host_mem,
                    "on_lap": _on_lap, "cands_before": cands_before,
                    "probes_before": probes_before,
                    "model": pick("hunt", case=item.get("case"), seed=item.get("seed")),
                    "max_turns": hunt_max_turns(
                        case=("suspected" if item.get("case") == "always_on"
                              else item.get("case")), seed=item.get("seed")),
                    "thinking": think("hunt", case=item.get("case"), seed=item.get("seed"))})
            if not prepared:
                continue
            _briefing = strategist.current_briefing() if strategist else ""
            _set_phase("hunt")
            def _run_one(p, _b=_briefing):
                return _hunt_one_lead(
                    p["item"], on_lap=p["on_lap"], resumed=p["resumed"],
                    host_mem=p["host_mem"], session=session, briefing=_b,
                    in_scope=in_scope, provider=provider, model=p["model"],
                    max_turns=p["max_turns"], thinking=p["thinking"], compaction=compaction)
            results = wave_mod.run_wave(prepared, _run_one, width=HUNT_WAVE_WIDTH)
            # MAIN THREAD: merge each result in wave order.
            broke = False
            for p, hres in results:
                if hres is None:
                    continue                 # worker error on this lead — skip its merge
                hunts += 1
                sd.mark_tested(p["key"])
                no_progress = _process_hunt_result(
                    hres, p["item"], p["key"], p["key"], p["cands_before"],
                    p["probes_before"], p["fresh_intel"], no_progress)
                if no_progress >= NO_PROGRESS_CAP:
                    broke = True
            if broke:
                break
```

Notes for the implementer:
- `lk` in the old code equalled `key`; pass `p["key"]` for both the `key` and `lk`
  parameters of `_process_hunt_result`.
- `sd.mark_tested(key)` was called inside the old block right after `run_hunt`; it is
  now called on the main thread before `_process_hunt_result` (which also calls
  `mark_tested` on the kill path — idempotent, safe).
- The `no_progress` reset semantics move to per-result; keep the existing
  `NO_PROGRESS_CAP` break but let it break the WAVE loop (via `broke`) as the old
  `break` broke the inner loop.

- [ ] **Step 3: Add a wave-loop determinism test**

Append to `agent/tests/test_wave.py`:

```python
def test_widthN_merge_order_is_input_order_for_deterministic_worker():
    # A deterministic worker + input-order merge => same result sequence at any width.
    leads = list(range(6))
    seq = wave_mod.run_wave(leads, lambda x: ("r", x), width=1)
    par = wave_mod.run_wave(leads, lambda x: ("r", x), width=4)
    assert seq == par                        # width-independent for a pure worker
```

- [ ] **Step 4: Run the full regression gate at width 4**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests -q`
Expected: PASS. If a specific orchestrator test asserts within-wave probe/pivot
sharing (a lead in a wave seeing a same-wave earlier lead's probes), that test encodes
the sequential assumption the spec documents as relaxed; set `HUNT_WAVE_WIDTH` via the
test's monkeypatch to 1 for that test, OR confirm the assertion is order-independent.
Do NOT weaken any safety/scope assertion to make a test pass — escalate if one fails.

- [ ] **Step 5: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add agent/orchestrator.py agent/config.py agent/tests/test_wave.py
git commit -m "feat(hunt): parallel wave loop — N dedicated per-class sub-agents

Replace the sequential lead-at-a-time inner loop with a wave loop: pop_wave (distinct
classes) -> main-thread analyst prep -> run_wave fans out _hunt_one_lead across a
thread pool -> _process_hunt_result merges each result in wave order (no lock). on_lap
is sd-bound at width-1 (byte-identical, crash-durable) and worker-local at width>1.
HUNT_WAVE_WIDTH=4. Spec-3 breadth preserved (a wave is a diverse pop).

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 8: LLM director — `direct_wave` + `apply_wave_plan`, bounded

Add the wave-boundary director: the Strategist reviews a wave's results + memory +
theory and returns a `WavePlan`; `apply_wave_plan` translates it into scope-gated
worklist effects. Bounded by `DIRECTOR_BUDGET`; zero calls under `--mock`/no strategist.

**Files:**
- Modify: `agent/strategist.py` (`direct_wave` + budget counter), `agent/strategist_effects.py` (`apply_wave_plan`), `agent/orchestrator.py` (wire at the wave boundary), `agent/config.py` (`DIRECTOR_BUDGET`, `HUNT_WAVE_CAP`)
- Test: `agent/tests/test_strategist_director.py`

**Interfaces:**
- Produces:
  - `Strategist.direct_wave(host, sd_state, wave_results, *, budget) -> dict | None` — a `WavePlan` dict `{"reprioritize": [str], "drop": [str], "spawn": [{"url","host","param","vuln_class"}], "direct_lead": {...}|None, "deepen": [str]}`, or `None` (no change / budget spent / error).
  - `apply_wave_plan(plan, *, worklist, pending, current_host, make_lead_fn=make_lead) -> dict` — applies the plan via existing `Worklist.reprioritize` + scope-gated `push`/`pending.add`. Returns `{"reprioritized","dropped","spawned_here","spawned_pending"}`.
  - `config.director_budget(n_hosts) -> int` returning `max(1, ceil(n_hosts / 3))`.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_strategist_director.py`:

```python
"""Spec 4 Task 8 — bounded LLM director: WavePlan -> scope-gated worklist effects."""
from amaterasu.agent import pivots as pv
from amaterasu.agent import strategist_effects as eff
from amaterasu.agent import config


def _wl(classes):
    seeds = [pv.make_lead(url=f"http://h/{i}", host="h", vuln_class=c, case="suspected")
             for i, c in enumerate(classes)]
    return pv.Worklist(seeds, is_tested=lambda k: False, in_scope=lambda h: h == "h")


class _Pending:
    def __init__(self): self.added = []
    def add(self, host, leads): self.added.append((host, leads))


def test_director_budget_formula():
    assert config.director_budget(1) == 1
    assert config.director_budget(3) == 1
    assert config.director_budget(10) == 4


def test_apply_wave_plan_reprioritizes_and_spawns_in_scope():
    wl = _wl(["sqli", "xss"])
    pend = _Pending()
    plan = {"reprioritize": ["xss"], "drop": ["sqli"],
            "spawn": [{"url": "http://h/new", "host": "h", "param": "q", "vuln_class": "ssti"}],
            "direct_lead": None, "deepen": []}
    out = eff.apply_wave_plan(plan, worklist=wl, pending=pend, current_host="h")
    assert out["spawned_here"] == 1
    assert out["dropped"] >= 1


def test_apply_wave_plan_refuses_out_of_scope_spawn():
    wl = _wl(["sqli"])
    pend = _Pending()
    plan = {"reprioritize": [], "drop": [], "direct_lead": None, "deepen": [],
            "spawn": [{"url": "http://evil/x", "host": "evil", "param": "", "vuln_class": "xss"}]}
    out = eff.apply_wave_plan(plan, worklist=wl, pending=pend, current_host="h")
    assert out["spawned_here"] == 0
    assert pend.added == []                       # out-of-scope host never enqueued


def test_apply_wave_plan_none_is_noop():
    wl = _wl(["sqli"])
    out = eff.apply_wave_plan(None, worklist=wl, pending=_Pending(), current_host="h")
    assert out == {"reprioritized": 0, "dropped": 0, "spawned_here": 0, "spawned_pending": 0}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_strategist_director.py -q`
Expected: FAIL — `AttributeError: module 'amaterasu.agent.config' has no attribute 'director_budget'` (then `strategist_effects` has no `apply_wave_plan`).

- [ ] **Step 3: Add config**

In `agent/config.py`:

```python
from math import ceil as _ceil

HUNT_WAVE_CAP = 12   # max waves per host before the director stops steering that host


def director_budget(n_hosts: int) -> int:
    """Bounded director steering calls per run — proportional to host count."""
    return max(1, _ceil(max(0, n_hosts) / 3))
```

(If `ceil` is already imported at module top, reuse it instead of `_ceil`.)

- [ ] **Step 4: Add `apply_wave_plan` to `strategist_effects.py`**

```python
def apply_wave_plan(plan, *, worklist, pending, current_host,
                    make_lead_fn=make_lead) -> dict:
    """Translate a director WavePlan into deterministic, scope-gated worklist effects.
    Reuses Worklist.reprioritize (boost/drop) and the scope-gated push/pending seam —
    identical safety to apply_theory_effects. Never raises (effects are never load-
    bearing); an out-of-scope spawn is silently refused by the push gate."""
    out = {"reprioritized": 0, "dropped": 0, "spawned_here": 0, "spawned_pending": 0}
    if not plan:
        return out
    try:
        boost = ""
        rep = [c for c in (plan.get("reprioritize") or []) if c]
        if rep:
            boost = rep[0]
        deepen = [c for c in (plan.get("deepen") or []) if c]
        if not boost and deepen:
            boost = deepen[0]
        out["dropped"] = worklist.reprioritize(
            boost_class=boost, drop_classes=plan.get("drop") or set())
        out["reprioritized"] = 1 if (boost or plan.get("drop")) else 0
        spawns = list(plan.get("spawn") or [])
        dl = plan.get("direct_lead")
        if isinstance(dl, dict) and dl.get("url"):
            spawns.append(dl)
        for nl in spawns:
            if not isinstance(nl, dict) or not nl.get("url"):
                continue
            host = nl.get("host") or _host_of(nl["url"])
            lead = make_lead_fn(url=nl["url"], host=host, param=nl.get("param", ""),
                                vuln_class=nl.get("vuln_class", ""), case="pivot",
                                signal=True)
            if not worklist._in_scope(lead.host):
                continue                         # scope gate — out-of-scope refused
            if lead.host == current_host:
                if worklist.push(lead):
                    out["spawned_here"] += 1
            else:
                pending.add(lead.host, [lead])
                out["spawned_pending"] += 1
    except Exception as exc:
        print(f"director effects: apply failed ({exc}) — skipped")
    return out
```

If `strategist_effects.py` lacks a URL-host helper, add near the top:

```python
from urllib.parse import urlparse as _urlparse


def _host_of(url: str) -> str:
    try:
        return _urlparse(url).netloc.split("@")[-1].split(":")[0]
    except Exception:
        return ""
```

- [ ] **Step 5: Add `Strategist.direct_wave`**

In `agent/strategist.py`, add a `self._director_calls = 0` line to `__init__` (next to
`self._reflections = 0`), and add the method:

```python
    def direct_wave(self, host, sd_state, wave_results, *, budget):
        """Review a completed wave (its results + current theory + memory) and return a
        WavePlan for the next wave, or None. Bounded by `budget` director calls/run;
        beyond budget -> None (degrade to pure worklist order). Never raises."""
        if budget is not None and self._director_calls >= budget:
            return None
        try:
            digest = state_digest(sd_state)
            outcomes = [{"vuln_class": (r or {}).get("vuln_class", ""),
                         "outcome": (r or {}).get("outcome", "")}
                        for r in (wave_results or [])]
            res = self._run_agent(
                "strategist", direct_wave_body(host, digest, outcomes), self.in_scope,
                provider=self.provider, model=self.model,
                thinking=self._thinking, tools_on=False)
            data = res.get("data") if isinstance(res, dict) else None
            if not isinstance(data, dict):
                return None
            self._director_calls += 1
            plan = {"reprioritize": data.get("reprioritize") or [],
                    "drop": data.get("drop") or [],
                    "spawn": data.get("spawn") or [],
                    "direct_lead": data.get("direct_lead"),
                    "deepen": data.get("deepen") or []}
            if self.elog is not None:
                try:
                    self.elog.emit("director", host=host, phase="hunt",
                                   detail={"reprioritize": plan["reprioritize"],
                                           "drop": plan["drop"],
                                           "spawn": len(plan["spawn"]),
                                           "call": self._director_calls})
                except Exception:
                    pass
            return plan
        except Exception:
            return None
```

Add a `direct_wave_body` builder near `reflect_body`:

```python
def direct_wave_body(host: str, digest: str, wave_outcomes: list[dict]) -> str:
    import json as _json
    return (
        f"You are the offensive director for {host}. A parallel wave of per-class hunt "
        f"agents just finished. Review the outcomes and the target state, then return a "
        f"plan for the NEXT wave. Do NOT send traffic; you only steer.\n\n"
        f"WAVE OUTCOMES: {_json.dumps(wave_outcomes)[:1500]}\n\n"
        f"TARGET STATE DIGEST:\n{digest}\n\n"
        f"Reply with a single ```json``` object: {{\"reprioritize\": [vuln_class...], "
        f"\"drop\": [vuln_class...], \"spawn\": [{{\"url\":..,\"host\":\"{host}\","
        f"\"param\":..,\"vuln_class\":..}}...], \"direct_lead\": {{same shape}}|null, "
        f"\"deepen\": [vuln_class...]}}. Ground every choice in the state/outcomes; "
        f"empty arrays if no change is warranted.")
```

- [ ] **Step 6: Wire the director at the wave boundary**

In `agent/orchestrator.py`, initialize the budget once before the host loop (where
`max_hunts` / host count is known):

```python
        _director_budget = director_budget(len(apex.state["subdomains"]))
        _waves_this_host = 0
```

Reset `_waves_this_host = 0` at the top of each host iteration. After the wave-merge
loop in Task 7 (after `if broke: break` — actually before it, so a director still runs
on the wave that tripped the cap), add:

```python
            _waves_this_host += 1
            if (strategist is not None and _waves_this_host <= HUNT_WAVE_CAP):
                _wave_outcomes = [{"vuln_class": p["item"].get("vuln_class", ""),
                                   "outcome": ""} for p, _h in results]
                _plan = strategist.direct_wave(
                    sub["host"], sd.state, _wave_outcomes, budget=_director_budget)
                apply_wave_plan(_plan, worklist=worklist, pending=pending,
                                current_host=sub["host"])
```

Import `apply_wave_plan` and `director_budget` at the top with the other strategist/
config imports. Under `--mock` `strategist` is `None` (existing behavior) → the
director block is skipped entirely → pure Spec-3 order preserved.

- [ ] **Step 7: Run tests**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_strategist_director.py agent/tests -q`
Expected: PASS (director unit tests + full agent suite green; `--mock`/None path
unchanged).

- [ ] **Step 8: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add agent/strategist.py agent/strategist_effects.py agent/orchestrator.py agent/config.py agent/tests/test_strategist_director.py
git commit -m "feat(hunt): bounded LLM director steers each wave (Strategist elevated)

After each parallel wave, strategist.direct_wave reviews outcomes + state + memory
and returns a WavePlan; apply_wave_plan translates it into scope-gated worklist
effects (reprioritize/drop/spawn/author-lead/deepen) via the existing reprioritize +
push/pending seam. Bounded by director_budget(hosts)=max(1,ceil(hosts/3)) +
HUNT_WAVE_CAP; None/--mock -> zero calls, pure Spec-3 order. Safety unchanged: every
director lead goes through the scope-gated push; the director never sends traffic.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Self-Review

**Spec coverage:**
- §3 Tier-1 deterministic fan-out (ThreadPool, pure workers, merge-after-join) → Tasks 1, 5, 6, 7. ✅
- §3 Tier-2 LLM director (wave-boundary review) → Task 8. ✅
- §4 units: wave executor (T1), pop_wave (T2), pure worker (T5), post-process (T6), director + effects (T8), seam (T3), config (T7/T8), `_dedup_seen` (T4). ✅
- §5 pure-worker no-lock state model → T5 (extract) + T7 (main-thread merge in wave order). ✅
- §6 bounded director + degrade + mock-zero + scope-gated spawn → T8 (budget formula, `HUNT_WAVE_CAP`, None guard, in-scope refusal test). ✅
- §7 folded minors (`_seen` 3×, `unhunted` always_on, no-lock) → T4 + documented in T5/T7. ✅
- §8 Spec-5 seam (`dedicated`/`skill_budget`, no-op) → T3. ✅
- §9 testing (width-1≡sequential, order-independence, director bounds, scope) → T1/T7 (determinism), T8 (director), existing suite (regression). ✅

**Placeholder scan:** No TBD/TODO. Tasks 5/6 are behavior-preserving EXTRACTIONS specified as precise mechanical moves + the existing-suite regression gate (the honest test for a pure refactor) rather than re-transcribing ~150 unchanged lines; each names the exact block, the one control-flow translation, and the gate command. All new code (wave.py, pop_wave, seam, director, effects, config) is complete. ✅

**Type consistency:** `run_wave(leads, hunt_one, *, width) -> [(lead, result)]` (T1) consumed by T7. `pop_wave(width) -> [Lead]` (T2) consumed by T7. `load_skill(name, *, budget)` / `build_context(..., dedicated, skill_budget)` / `run_agent(..., dedicated, skill_budget)` (T3) — defaults byte-identical. `_hunt_one_lead(item, *, on_lap, ...) -> hres` (T5) and `_process_hunt_result(...) -> no_progress` (T6) consumed by T7. `direct_wave(host, sd_state, wave_results, *, budget) -> WavePlan|None` (T8), `apply_wave_plan(plan, *, worklist, pending, current_host) -> dict` (T8), `director_budget(n_hosts) -> int` (T8) — all consistent across the director test, `strategist.py`, and the orchestrator wiring. ✅

## Execution Handoff

**Plan complete and saved to `docs/superpowers/plans/2026-07-14-spec4-parallel-dedicated-hunts.md`.** Recommended: subagent-driven-development (fresh implementer per task + task review), continuing on branch `feat/vuln-class-breadth`.

**Risk notes for the executor:**
- Tasks 5/6 are the delicate extractions; their gate is the FULL existing `agent/tests` suite staying green (behavior-preserving). If the suite breaks, the move was not faithful — do not paper over with test edits.
- Task 7 flips concurrency ON (width 4). A deterministic FakeProvider + input-order merge keeps it byte-equivalent EXCEPT within-wave probe/pivot visibility (documented relaxation). A test that breaks purely on within-wave ordering encodes the sequential assumption — pin it to width-1, never weaken a safety/scope assertion.
- Task 8 adds the only new LLM cost; it is budget-bounded and mock-zero. Verify a `--mock` run makes ZERO director calls before trusting cost.
- **Post-merge (paid, user-gated):** a real Tier-B eval run confirms wall-time drops vs the Spec-3 baseline and that the director demonstrably redirects a wave (a spawned/deepened class the pure worklist would not reach as early) — not an automated code task.
