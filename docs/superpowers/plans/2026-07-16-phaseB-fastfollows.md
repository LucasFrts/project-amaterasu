# Phase B fast-follows — quota-reserve leak + telemetry/hardening polish — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close the five deferred fast-follows from the Phase B final review — chiefly the `pop_wave` reserve-slot leak that lets the width=4 XSS quota reserve be bypassed — with pure deterministic code + tests.

**Architecture:** Five independent fixes on one branch (`fix/phaseB-fastfollows` off `main`), one commit each, TDD RED→GREEN. FF-1 (the real bug) fixes `Worklist.pop_wave` accounting; FF-3 hardens `_allowance`; both live in `agent/pivots.py`. FF-2 fixes `loop_detected` telemetry in `agent/orchestrator.py`. FF-4 normalizes a scheme-less `--target-base` at the seed-URL ingest. FF-5 is a test-only close of T3.

**Tech Stack:** Python 3, pytest. Run pytest from INSIDE the repo (`conftest.py` roots imports; no PYTHONPATH).

**Spec:** `docs/superpowers/specs/2026-07-16-phaseB-fastfollows-design.md`

## Global Constraints

- Package rooting: imports `amaterasu.<sub>`; `python3 -m pytest agent/tests` and `eval/tests` from INSIDE the repo, no PYTHONPATH.
- Deterministic-code-first: every task is pure code, NO LLM, NO new phase, NO scope/promote/ROE change.
- `feedback_generic_over_juiceshop`: all changes generic — no Juice-Shop / challenge coupling. FF-4 fixes generic seed-URL normalization, not an eval adapter.
- `feedback_subagent_stray_commit_sweep` + parallel-session hazard: the working tree carries unrelated strays (`eval/results/*`, `stripchat.com/`, `scratch-eval*.log`, other-branch docs) and another session has been active in this checkout. Implementers `git add` EXPLICIT paths only, never `git add -A`. **Before the first commit, confirm the current branch is `fix/phaseB-fastfollows`** (`git branch --show-current`); if not, stop and report.
- Never delete/weaken an existing test; a value change updates the assertion to the new intended value.
- `wave.run_wave` and the width=1 sequential anchor are UNTOUCHED by this plan.
- Base branch: create `fix/phaseB-fastfollows` off current `main` (has Phase A + Phase B + playbook work). Line numbers below are current-main approximations — match on the quoted code, not the line number.

---

### Task 1: FF-1 — fix the `pop_wave` reserve-slot leak (closes T4)

**Files:**
- Modify: `agent/pivots.py` (`pop_wave`, ~:145-147)
- Test: `agent/tests/test_worklist_diversity.py`

**Interfaces:**
- Consumes: `Worklist(seeds, *, is_tested, in_scope)`, `Worklist.pop_wave(width)`, `Worklist._served: dict[str,int]`, `config.HIGH_VALUE_CLASSES`, `config.COVERAGE_SLOTS_HIGH_VALUE`.
- Produces: `pop_wave` no longer charges a coverage slot for a deferred (unhunted) lead — a high-value class's `COVERAGE_SLOTS_HIGH_VALUE` allowance is spent only by leads actually placed in a wave.

**Root cause:** `pop_wave` calls `pop()` (which does `self._served[vc] += 1`), and on a same-class collision defers the lead back to the heap WITHOUT undoing that increment. At width=4 a high-value class's allowance can be exhausted by deferrals in one wave-fill, so its extra strong leads fall to depth instead of the coverage phase.

- [ ] **Step 1: Write the failing tests**

Read `agent/tests/test_worklist_diversity.py` first for its real `Lead`/`Worklist` seed helper and how it monkeypatches `config.HIGH_VALUE_CLASSES`/`COVERAGE_SLOTS_HIGH_VALUE` (mirror the existing style; the helpers below are illustrative — use the file's actual constructors).

```python
# in agent/tests/test_worklist_diversity.py
from amaterasu.agent import config
from amaterasu.agent.pivots import Worklist, Lead

def _lead(url, vc, prio, param=""):
    return Lead(url=url, host="h", param=param, vuln_class=vc, priority=prio,
                depth=0, case="seed")

def test_pop_wave_serves_all_high_value_leads_across_waves(monkeypatch):
    monkeypatch.setattr(config, "HIGH_VALUE_CLASSES", frozenset({"xss"}))
    monkeypatch.setattr(config, "COVERAGE_SLOTS_HIGH_VALUE", 3)
    seeds = [
        _lead("http://h/a?q=1", "xss", 1.0, param="q"),
        _lead("http://h/b?q=2", "xss", 2.0, param="q"),
        _lead("http://h/c?q=3", "xss", 3.0, param="q"),
        _lead("http://h/login", "sqli", 1.5, param="email"),
    ]
    wl = Worklist(seeds, is_tested=lambda k: False, in_scope=lambda h: True)
    served = []
    while True:
        wave = wl.pop_wave(4)
        if not wave:
            break
        served.extend(l.url for l in wave if l.vuln_class == "xss")
    # all THREE xss leads get served across waves — none dropped by the deferral leak
    assert sorted(served) == ["http://h/a?q=1", "http://h/b?q=2", "http://h/c?q=3"]

def test_pop_wave_reserve_composes_with_exempt_and_baseline(monkeypatch):
    monkeypatch.setattr(config, "HIGH_VALUE_CLASSES", frozenset({"xss"}))
    monkeypatch.setattr(config, "COVERAGE_SLOTS_HIGH_VALUE", 2)
    # one exempt (preempts) + one baseline (lowest tier) + a 2-lead high-value class
    seeds = [
        _lead("http://h/a?q=1", "xss", 5.0, param="q"),
        _lead("http://h/b?q=2", "xss", 6.0, param="q"),
    ]
    exempt = Lead(url="http://h/cve", host="h", param="", vuln_class="rce",
                  priority=9.0, depth=0, case=sorted(config.QUOTA_EXEMPT_CASES)[0])
    baseline = Lead(url="http://h/probe", host="h", param="", vuln_class="csrf",
                    priority=0.0, depth=0, case=sorted(config.BASELINE_COVERAGE_CASES)[0])
    wl = Worklist([*seeds, exempt, baseline], is_tested=lambda k: False,
                  in_scope=lambda h: True)
    order = []
    while True:
        wave = wl.pop_wave(4)
        if not wave:
            break
        order.append([l.vuln_class for l in wave])
    flat = [vc for w in order for vc in w]
    assert flat[0] == "rce"                 # exempt preempts first
    assert flat.count("xss") == 2           # both high-value leads still served
    assert flat[-1] == "csrf"               # baseline is lowest tier
```

- [ ] **Step 2: Run to verify failure**

Run: `python3 -m pytest agent/tests/test_worklist_diversity.py -k pop_wave_serves_all_high_value -v`
Expected: FAIL — only one or two xss urls served (the deferred leads got charged a slot and were skipped from coverage).

- [ ] **Step 3: Write minimal implementation**

In `agent/pivots.py`, `pop_wave`, replace the same-class defer branch (currently):

```python
            if vc in seen_classes:
                deferred.append(lead)      # same class this wave — serve it later
                continue
```

with:

```python
            if vc in seen_classes:
                # this lead is going back to the heap UNHUNTED — undo the coverage
                # slot pop() just charged to its class, else deferrals silently exhaust
                # a high-value class's allowance (PB2a reserve leak).
                self._served[vc] = max(0, self._served.get(vc, 0) - 1)
                deferred.append(lead)      # same class this wave — serve it later
                continue
```

- [ ] **Step 4: Run tests**

Run: `python3 -m pytest agent/tests/test_worklist_diversity.py agent/tests/test_pivots_wave.py -q`
Expected: PASS (both new cases + existing diversity/wave tests). Then full agent suite:
Run: `python3 -m pytest agent/tests -q`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/pivots.py agent/tests/test_worklist_diversity.py
git commit -m "fix(hunt): pop_wave must not charge a coverage slot for a deferred lead (FF-1)

pop_wave popped via pop() (which increments _served[vc]) then deferred same-class
leads back to the heap without undoing the increment, so at width=4 a high-value
class's COVERAGE_SLOTS_HIGH_VALUE allowance was exhausted by deferrals and its
extra strong leads fell to depth instead of coverage. Decrement on defer. Closes
the T4 multi-slot x wave test gap.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 2: FF-3 — normalize the `HIGH_VALUE_CLASSES` membership test

**Files:**
- Modify: `agent/pivots.py` (`_allowance`, ~:65-69; add import)
- Test: `agent/tests/test_worklist_diversity.py`

**Interfaces:**
- Consumes: `vuln_catalog.normalize_vuln_class(vc) -> str`, `config.HIGH_VALUE_CLASSES`, `config.COVERAGE_SLOTS_HIGH_VALUE`.
- Produces: `_allowance` (and `_covered`, which delegates to it) grants the reserve to a non-canonical alias of a high-value class. `_served` keying is UNCHANGED (still by the lead's `vc`).

**Root cause:** `_allowance` checks `vc in config.HIGH_VALUE_CLASSES` on the raw class; a non-canonical alias (e.g. `"cross-site-scripting"`) would miss the reserve. Defense-in-depth (PB1c already canonicalizes at emit/store, so unreachable today).

- [ ] **Step 1: Write the failing test**

First verify an alias exists: check that `vuln_catalog._CANON_ALIASES` (or `normalize_vuln_class`) maps some token to a member of the default `HIGH_VALUE_CLASSES` (e.g. an alias of `xss`, `sqli`, `rce`, or `auth-bypass`). If one exists, use it; if none does, monkeypatch a temporary alias rather than inventing a catalog entry.

```python
# in agent/tests/test_worklist_diversity.py
from amaterasu.agent import config
from amaterasu.agent.pivots import Worklist
from amaterasu.agent.vuln_catalog import normalize_vuln_class

def test_alias_class_gets_high_value_reserve(monkeypatch):
    monkeypatch.setattr(config, "HIGH_VALUE_CLASSES", frozenset({"xss"}))
    monkeypatch.setattr(config, "COVERAGE_SLOTS_HIGH_VALUE", 3)
    # pick an alias that normalize_vuln_class maps to "xss"; assert one exists first
    alias = next((a for a in ["cross-site-scripting", "reflected-xss", "stored-xss"]
                  if normalize_vuln_class(a) == "xss"), None)
    assert alias is not None, "no known alias normalizes to xss — use a monkeypatched alias"
    wl = Worklist([], is_tested=lambda k: False, in_scope=lambda h: True)
    assert wl._allowance(alias) == config.COVERAGE_SLOTS_HIGH_VALUE
    assert wl._allowance("csrf") == 1
```

- [ ] **Step 2: Run to verify failure**

Run: `python3 -m pytest agent/tests/test_worklist_diversity.py -k alias_class_gets_high_value -v`
Expected: FAIL — `_allowance(alias)` returns 1 (raw alias not in `HIGH_VALUE_CLASSES`). (If the assert on `alias is not None` fires, switch to a monkeypatched alias per the spec and re-run.)

- [ ] **Step 3: Write minimal implementation**

In `agent/pivots.py`, add the import near the existing `from amaterasu.agent import config` (line ~13):

```python
from amaterasu.agent.vuln_catalog import normalize_vuln_class
```

Change `_allowance`:

```python
    def _allowance(self, vc: str) -> int:
        """Coverage slots for a class in the coverage phase: HIGH_VALUE_CLASSES
        (PB2a) get COVERAGE_SLOTS_HIGH_VALUE, everything else gets 1. Normalize the
        membership test so a non-canonical alias still earns the reserve (FF-3)."""
        canon = normalize_vuln_class(vc)
        return (config.COVERAGE_SLOTS_HIGH_VALUE
                if canon in config.HIGH_VALUE_CLASSES else 1)
```

(`_covered` delegates to `_allowance`, so it inherits the fix. Do NOT change `_served` keying.)

- [ ] **Step 4: Run tests**

Run: `python3 -m pytest agent/tests/test_worklist_diversity.py -q`
Expected: PASS. Then full agent suite:
Run: `python3 -m pytest agent/tests -q`
Expected: PASS (canonical inputs unchanged — no existing test regresses).

- [ ] **Step 5: Commit**

```bash
git add agent/pivots.py agent/tests/test_worklist_diversity.py
git commit -m "harden(hunt): normalize vuln_class in the high-value allowance check (FF-3)

_allowance keyed the reserve on the raw class, so a non-canonical alias would
silently miss it. Normalize the HIGH_VALUE_CLASSES membership test only (not the
_served key). Defense-in-depth; canonical inputs unchanged.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 3: FF-2 — `loop_detected.consecutive` reports the tripping value

**Files:**
- Modify: `agent/orchestrator.py` (wave-merge loop, ~:1255-1274)
- Test: `agent/tests/test_orchestrator.py`

**Interfaces:**
- Consumes: the wave-merge loop, `NO_PROGRESS_CAP`, `elog.emit`.
- Produces: at most one `loop_detected` per wave (unchanged from PB4b) whose `detail["consecutive"]` is the `no_progress` value AT THE MOMENT the cap first tripped, not the end-of-loop value.

**Root cause:** the emit reads `no_progress` after the full merge loop; if a later lead in the wave resets progress while an earlier lead tripped the cap, the event reports `consecutive=0` while still breaking.

- [ ] **Step 1: Write the failing test**

Read `test_orchestrator.py` for the existing width=2 loop-detected harness (the PB4b `test_loop_detected_single_emit_per_wave` and the PB4a `test_wave_outcomes_carry_the_real_outcome_not_blank` drive real `run()` with an injected provider + `HUNT_WAVE_WIDTH=2`; mirror that). Drive a wave where the FIRST processed lead trips `NO_PROGRESS_CAP` and a LATER lead returns a real reply (resetting `no_progress` to 0).

```python
# in agent/tests/test_orchestrator.py — mirror the existing width=2 loop-detected harness
def test_loop_detected_reports_tripping_consecutive(...):   # use the file's fixtures
    # wave: lead-1 empty (trips cap), lead-2 real reply (resets no_progress to 0)
    ...  # run the merge loop with NO_PROGRESS_CAP small enough that lead-1 trips
    loops = [e for e in recorded_events if e["type"] == "loop_detected"]
    assert len(loops) == 1
    assert loops[0]["detail"]["consecutive"] == NO_PROGRESS_CAP   # not 0
```

- [ ] **Step 2: Run to verify failure**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -k loop_detected_reports_tripping -v`
Expected: FAIL — `consecutive` is 0 (last result's value), not `NO_PROGRESS_CAP`.

- [ ] **Step 3: Write minimal implementation**

In `agent/orchestrator.py`, in the wave-merge loop, add a `trip_consecutive` snapshot and set it when the cap FIRST trips; emit that value:

```python
            broke = False
            trip_consecutive = 0
            wave_outcomes = []
            for p, hres in results:
                if hres is None:
                    continue
                hunts += 1
                sd.mark_tested(p["key"])
                no_progress, _outcome = _process_hunt_result(
                    hres, p["item"], p["key"], p["key"], p["cands_before"],
                    p["probes_before"], p["fresh_intel"], no_progress, p["lead"])
                wave_outcomes.append({"vuln_class": p["item"].get("vuln_class", ""),
                                       "outcome": _outcome})
                if no_progress >= NO_PROGRESS_CAP and not broke:
                    trip_consecutive = no_progress
                    broke = True
            if broke:
                elog.emit("loop_detected", host=sub["host"], phase="hunt",
                          detail={"reason": "consecutive_no_progress",
                                  "consecutive": trip_consecutive,
                                  "phase": "hunt", "host": sub["host"]})
```

(Only the value source changes — the single-emit-per-wave shape from PB4b is preserved. The `not broke` guard keeps the first trip's value.)

- [ ] **Step 4: Run tests**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -q`
Expected: PASS (new case + the PB4b single-emit test still green). Then full agent suite:
Run: `python3 -m pytest agent/tests -q`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_orchestrator.py
git commit -m "fix(hunt): loop_detected reports the tripping consecutive value (FF-2)

The single-emit read no_progress after the full merge loop, so a later lead that
reset progress made the event report consecutive=0 while still breaking. Snapshot
the value at the first trip.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 4: FF-4 — scheme-less `--target-base` normalizes instead of silently dropping all leads

**Files:**
- Modify: `agent/fingerprint.py` (`target_url`, where `AMATERASU_TARGET_BASE` is read) — the single point the base becomes a seed URL, reached via `agent/orchestrator.py:_host_seed_url`
- Test: the unit test file for `fingerprint.target_url` (locate it: `agent/tests/test_fingerprint.py` or similar)

**Interfaces:**
- Consumes: `os.environ["AMATERASU_TARGET_BASE"]`, `urllib.parse.urlsplit`.
- Produces: a scheme-less base (`localhost:3000`) becomes `http://localhost:3000/…` (prepend `http://` + a logged warning); an already-schemed base is unchanged. The resulting seed URL passes `Worklist._looks_like_url`.

**Root cause:** `_looks_like_url` (PB3) rejects a scheme-less URL; since `push` is the single choke-point, a scheme-less `--target-base` makes every seed lead for that host silently fail the guard → zero hunt.

- [ ] **Step 1: Read the ingest point**

Open `agent/fingerprint.py` and find `target_url` + where it reads `AMATERASU_TARGET_BASE`. Confirm this is the function `_host_seed_url` (orchestrator.py:376) delegates to. This is where the normalization belongs — NOT in `_looks_like_url` (the guard stays strict).

- [ ] **Step 2: Write the failing test**

```python
# in the fingerprint test file (match its existing import/fixture style)
import os
from amaterasu.agent import fingerprint as fp

def test_target_url_normalizes_schemeless_base(monkeypatch):
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "localhost:3000")
    url = fp.target_url("localhost")
    assert url.startswith("http://localhost:3000"), url   # scheme prepended
    # and it must pass the worklist guard
    from amaterasu.agent.pivots import _looks_like_url
    assert _looks_like_url(url.rstrip("/") + "/")

def test_target_url_leaves_schemed_base_unchanged(monkeypatch):
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "http://localhost:3000")
    assert fp.target_url("localhost").startswith("http://localhost:3000")
```

- [ ] **Step 3: Run to verify failure**

Run: `python3 -m pytest <fingerprint-test-file> -k schemeless_base -v`
Expected: FAIL — a scheme-less base flows through without a scheme (or produces a URL `_looks_like_url` rejects).

- [ ] **Step 4: Write minimal implementation**

In `agent/fingerprint.py`, at the point the base value is resolved from `AMATERASU_TARGET_BASE`, if it lacks an http(s) scheme, prepend `http://` and warn once. Example (adapt to the actual local variable name):

```python
from urllib.parse import urlsplit
...
    base = os.environ.get("AMATERASU_TARGET_BASE")
    if base and urlsplit(base).scheme not in ("http", "https"):
        print(f"fingerprint: --target-base {base!r} has no scheme; assuming http:// "
              "(a scheme-less base would drop every lead at the url guard).")
        base = "http://" + base
    ...
```

Keep an already-schemed base untouched. Ensure the normalized base is what the rest of `target_url` uses to build the returned URL.

- [ ] **Step 5: Run tests**

Run: `python3 -m pytest <fingerprint-test-file> -q`
Expected: PASS. Then full agent suite (the eval path uses a schemed base, exercising the unchanged branch):
Run: `python3 -m pytest agent/tests -q`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add agent/fingerprint.py <fingerprint-test-file>
git commit -m "fix(hunt): normalize a scheme-less --target-base instead of dropping all leads (FF-4)

_looks_like_url (PB3) rejects a scheme-less URL, and push is the single enqueue
choke-point, so a scheme-less --target-base silently zero-hunted a host. Prepend
http:// + warn at the seed-URL ingest; the guard stays strict, schemed bases are
unchanged.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 5: FF-5 — dedicated most-recent-reject test (closes T3)

**Files:**
- Test only: `eval/tests/test_miss_report.py` (NO change to `eval/miss_report.py`)

**Interfaces:**
- Consumes: `categorize_misses(events, state, challenges)`; the `candidate-rejected` category reads `vc_rejects[-1]` (miss_report.py:34).
- Produces: a test asserting the reported reject reason is the MOST RECENT one.

**Root cause:** PB1c changed `vc_rejects[0]`→`[-1]` with no test distinguishing first-vs-last. Behavior is correct; only the assertion is missing.

- [ ] **Step 1: Write the test**

Read `eval/tests/test_miss_report.py` for the real event `type`/`detail` key names and the `categorize_misses` call shape used by existing reject tests, then add:

```python
def test_candidate_rejected_reports_most_recent_reason():
    ch = [{"name": "x", "solved": False, "vuln_class": "xss"}]
    rejects = [
        {"type": "candidate_rejected", "detail": {"vuln_class": "xss", "reason": "first-reason"}},
        {"type": "candidate_rejected", "detail": {"vuln_class": "xss", "reason": "second-reason"}},
    ]
    m = categorize_misses(events=rejects, state={"surface": [{"vuln_class": "xss"}]},
                          challenges=ch)
    assert m[0]["category"] == "candidate-rejected"
    assert "second-reason" in m[0]["reason"]   # [-1], not [0]
```

(If the real reject event `type` or `detail` keys differ from the above, match the file's actual shape — the point is two rejects, assert the LAST reason wins.)

- [ ] **Step 2: Run to verify it passes (characterization)**

Run: `python3 -m pytest eval/tests/test_miss_report.py -k most_recent_reason -v`
Expected: PASS (it characterizes the already-correct `[-1]` behavior). If it FAILS, the event shape is wrong — fix the fixture to match the file, not the assertion.

- [ ] **Step 3: Run the eval suite**

Run: `python3 -m pytest eval/tests -q`
Expected: PASS.

- [ ] **Step 4: Commit**

```bash
git add eval/tests/test_miss_report.py
git commit -m "test(eval): assert candidate-rejected uses the most-recent reason (FF-5)

PB1c switched vc_rejects[0]->[-1] with no test distinguishing first-vs-last. Add
a two-reject case asserting the last reason wins. Closes T3.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 6: full-suite regression gate

**Files:** none (verification).

- [ ] **Step 1: Full suites**

Run: `python3 -m pytest agent/tests eval/tests -q`
Expected: PASS (all green — FF-1..FF-5).

- [ ] **Step 2: Confirm no unrelated strays were committed**

Run: `git log --oneline main..HEAD` (expect exactly 5 commits, FF-1..FF-5) and `git show --stat <each sha>` (each touches only its named files).
Expected: only `agent/pivots.py`, `agent/orchestrator.py`, `agent/fingerprint.py`, and the three test files across the five commits. No `eval/results/*`, `scratch-eval*`, `stripchat.com/`, or docs.

- [ ] **Step 3: Hand off**

Fast-follows complete. Merge `fix/phaseB-fastfollows` to `main` the same way Phase B did (fast-forward if linear). The deferred paid Tier-B eval remains the real XSS-gain acceptance gate.

---

## Self-Review

**Spec coverage:** FF-1 pop_wave leak → Task 1 (+ T4 tests). FF-3 normalize allowance → Task 2. FF-2 loop_detected value → Task 3. FF-4 scheme-less target-base → Task 4. FF-5 miss_report reject test (T3) → Task 5. Final gate → Task 6. ✅

**Placeholder scan:** No TBD/"handle edge cases". Task 3's test body and Task 4's test-file path say "locate/match the existing harness/shape" — concrete read-the-existing-code instructions against real symbols (`test_loop_detected_single_emit_per_wave`, `target_url`, `categorize_misses`), not placeholders; the code steps all show exact code. ✅

**Type consistency:** `_served: dict[str,int]` and the `max(0, get-1)` decrement (Task 1) match the existing increment shape. `normalize_vuln_class(vc) -> str` (Task 2) used only in the `_allowance` membership test, `_served` keying unchanged. `trip_consecutive: int` (Task 3) threaded through the same loop the PB4a/PB4b tasks built. `_looks_like_url` (Task 4) referenced read-only. `categorize_misses` signature (Task 5) matches Tasks-2/5 of the Phase B plan. ✅

**Ordering:** All five fixes are independent. Task 1 and Task 2 both touch `agent/pivots.py` — Task 1 the defer branch, Task 2 `_allowance` + an import; non-overlapping hunks, but run Task 1 first (its tests exercise the reserve `_allowance` reads). Task 4 is the only seed-path change — isolated to its own commit. ✅

## Execution Handoff

**Plan complete and saved to `docs/superpowers/plans/2026-07-16-phaseB-fastfollows.md`. Two execution options:**

**1. Subagent-Driven (recommended)** — fresh subagent per task, two-stage review between tasks, fast iteration.

**2. Inline Execution** — batch execution in this session with checkpoints via executing-plans.

**Which approach?**
