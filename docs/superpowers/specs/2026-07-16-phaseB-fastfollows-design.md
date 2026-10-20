# Phase B fast-follows — quota-reserve leak + telemetry/hardening polish — Design Spec

**Date:** 2026-07-16
**Branch (proposed):** `fix/phaseB-fastfollows` (off `main` @ 33a6167, which now carries all of Phase B)
**Source:** the Phase B final whole-branch review (opus, `82ed712..33a6167`) — verdict *ready-to-merge YES*, findings all Minor/deferred. This spec bundles those deferred fast-follows into one branch.

## Context

Phase B shipped the XSS quota-reserve fix (`Worklist.pop` serves `HIGH_VALUE_CLASSES` up to `COVERAGE_SLOTS_HIGH_VALUE=3` coverage slots, others 1), the recon-garbage filter (`_looks_like_url` at `Worklist.push`), honest per-lead telemetry, and the width=4 parallel wave. It is merged to `main`. The final review confirmed all five composition concerns sound, but flagged one **real correctness-of-intent bug** (the reserve is partially bypassed at width=4) plus four polish/hardening items. None block; all are cheap. This spec turns them into a single deterministic-code fast-follow.

The one that matters (FF-1) makes the flagship reserve "work by accident of budget headroom" instead of by construction — worth closing, and it also closes carried-Minor **T4** (missing multi-slot × wave test).

## Goals

- **FF-1** Fix the `pop_wave` reserve-slot leak so a high-value class's `COVERAGE_SLOTS_HIGH_VALUE` allowance is consumed only by leads that are actually **hunted**, not by leads deferred back to the heap. Lock it with a `pop_wave(width=4)` × high-value test (closes **T4**).
- **FF-2** Make `loop_detected`'s `consecutive` report the value **at the moment the cap tripped**, not the end-of-loop value.
- **FF-3** Harden `_covered`/`_allowance` so a non-canonical class alias still receives the reserve (normalize the `HIGH_VALUE_CLASSES` membership test).
- **FF-4** Turn a scheme-less `--target-base` from a **silent zero-hunt** into a normalized run (prepend `http://` + a logged warning) — the guard stays strict, the ingest point gets forgiving.
- **FF-5** Add the dedicated `miss_report` most-recent-reject test (closes carried-Minor **T3**).

## Non-goals

- No redesign of `pop`/`pop_wave` diversity semantics — FF-1 is a one-line accounting fix, not a rewrite.
- No change to `wave.run_wave` (the width=1 byte-equivalent anchor stays untouched).
- No new LLM phase, no scope/promote/ROE change. Deterministic code only.
- Not the paid Tier-B eval — that remains the separate real-XSS-gain acceptance gate.

## Global constraints

- Package rooting: `amaterasu.<sub>`; pytest from INSIDE the repo (`conftest.py` roots imports, no PYTHONPATH).
- `feedback_generic_over_juiceshop`: every change generic — no Juice-Shop / challenge coupling. FF-4 fixes generic seed-URL normalization, not an eval adapter.
- Never delete/weaken an existing test; a value change updates the assertion to the new intended value.
- Commit scope (`feedback_subagent_stray_commit_sweep`): the working tree carries unrelated strays (`eval/results/*`, `stripchat.com/`, `scratch-eval*.log`, other-branch docs) **and this checkout may be on a parallel branch** — implementers `git add` explicit paths only, never `git add -A`. **Confirm the branch is `fix/phaseB-fastfollows` before the first commit.**
- Width=1 stays the sequential regression anchor; nothing here touches it.

---

## FF-1 — `pop_wave` reserve-slot leak (the real fix; closes T4)

**Files:** `agent/pivots.py` (`pop_wave`, ~:130-152) · test `agent/tests/test_worklist_diversity.py`

**Root cause.** After PB2a, `_served` is a per-class **count**. `pop_wave` fills a wave of distinct classes by calling `self.pop()` (which increments `_served[vc]`), and when the popped lead's class is already in the current wave it **defers** the lead back to the heap — *without undoing the increment*. So every deferral still spends one of that class's coverage slots. At width=4 a high-value class with 3 strong leads can have its allowance (`_served["xss"]==3`) exhausted inside a single wave-fill by 1 hunted + 2 deferred leads → the 2 deferred leads fall to the best-first **depth** phase instead of the coverage phase the reserve intends. The old set-based `_served` made the defer-and-re-add idempotent; the count made it lossy. (Non-harmful today only because the raised 64 budget cap gives the depth phase room — the review confirmed all K still get hunted, by luck of headroom, not design.)

**Design.** A deferred lead is *not* hunted, so its `pop()`-time increment must be reversed before it is re-queued. Decrement `_served[vc]` when deferring.

**Fix.** In `pop_wave`, in the `if vc in seen_classes:` branch, before `deferred.append(lead)`:

```python
            if vc in seen_classes:
                # this lead is going back to the heap unhunted — undo the slot that
                # pop() just charged to its class, else deferrals silently exhaust a
                # high-value class's coverage allowance (PB2a reserve leak).
                self._served[vc] = max(0, self._served.get(vc, 0) - 1)
                deferred.append(lead)      # same class this wave — serve it later
                continue
```

`max(0, …)` is defensive; `pop()` always incremented first so it cannot legitimately go negative.

**Tests (close T4).** Add to `test_worklist_diversity.py` (use the file's real `Lead`/`Worklist` construction, and `monkeypatch` `config.HIGH_VALUE_CLASSES`/`COVERAGE_SLOTS_HIGH_VALUE` as the existing tests do):
1. `test_pop_wave_serves_all_high_value_leads_across_waves`: seed a high-value class (`xss`, `HIGH_VALUE_CLASSES={"xss"}`, slots=3) with 3 strong `?q=` leads + a couple of other-class leads; drive successive `pop_wave(4)` calls until empty; assert **all 3** xss leads are returned across the waves (each in a distinct wave), never dropped to depth-only.
2. `test_pop_wave_reserve_composes_with_exempt_and_baseline`: with a non-empty `HIGH_VALUE_CLASSES` and a multi-lead high-value class, add a `QUOTA_EXEMPT_CASES` lead and a `BASELINE_COVERAGE_CASES` lead; assert exempt still preempts, baseline is still lowest tier, and the high-value reserve still serves its K leads — the interaction the task review only hand-traced.

**Risk.** Low. Change is local to the defer branch; `pop()` and the exempt/baseline branches are untouched. The `_queued` key of the deferred lead is unchanged (still re-pushed directly).

---

## FF-2 — `loop_detected.consecutive` reports the tripping value

**Files:** `agent/orchestrator.py` (wave-merge loop, ~:1255-1274) · test `agent/tests/test_orchestrator.py`

**Root cause.** The emit (moved out of the loop in PB4b) reads `no_progress` *after* the full merge loop — i.e. the last processed result's counter. If a later lead in the same wave resets progress (`no_progress=0`) while an earlier lead tripped the cap (`broke=True`), the event reports `consecutive=0` while still (correctly) breaking. Cosmetic, but misleading telemetry.

**Design.** Snapshot the counter at the instant the cap first trips.

**Fix.** In the merge loop, capture the value when `broke` is first set; emit that:

```python
            broke = False
            trip_consecutive = 0
            wave_outcomes = []
            for p, hres in results:
                ...
                if no_progress >= NO_PROGRESS_CAP and not broke:
                    trip_consecutive = no_progress
                    broke = True
            if broke:
                elog.emit("loop_detected", host=sub["host"], phase="hunt",
                          detail={"reason": "consecutive_no_progress",
                                  "consecutive": trip_consecutive,
                                  "phase": "hunt", "host": sub["host"]})
```

(Keep the single-emit-per-wave shape from PB4b; only the value source changes. The `not broke` guard keeps the first trip's value even if a later lead also caps.)

**Test.** Extend/add to the existing width=2 loop-detected test: a wave where lead-1 trips the cap (`no_progress` at `NO_PROGRESS_CAP`) and lead-2 resets it (returns a real reply); assert exactly one `loop_detected` **and** its `detail["consecutive"] == NO_PROGRESS_CAP` (not 0).

**Risk.** Very low; pure telemetry-accuracy change.

---

## FF-3 — normalize the `HIGH_VALUE_CLASSES` membership test

**Files:** `agent/pivots.py` (`_allowance`/`_covered`, ~:99-107; import) · test `agent/tests/test_worklist_diversity.py`

**Root cause.** `_allowance` checks `vc in config.HIGH_VALUE_CLASSES` on the raw `vuln_class`. If any producer ever emits a non-canonical alias (e.g. `"cross-site-scripting"` for `"xss"`), it silently misses the reserve. Low risk today (PB1c canonicalizes at emit/store sites; all six tokens are canonical), so this is defense-in-depth.

**Design.** Normalize **only** the membership test — do not rekey `_served`. Rekeying would be a larger refactor and risks double-counting; normalizing just the allowance check guarantees an alias still gets K slots, and the worst residual (two aliases counted separately) is a harmless minor over-serve.

**Fix.** Import the canonicalizer and normalize at the check:

```python
from amaterasu.agent.vuln_catalog import normalize_vuln_class

    def _allowance(self, vc: str) -> int:
        canon = normalize_vuln_class(vc)
        return (config.COVERAGE_SLOTS_HIGH_VALUE
                if canon in config.HIGH_VALUE_CLASSES else 1)
```

`_covered` already delegates to `_allowance`, so it inherits the fix; `_served` stays keyed by the lead's `vc` as before.

**Test.** `test_alias_class_gets_high_value_reserve`: `HIGH_VALUE_CLASSES={"xss"}`, seed leads whose `vuln_class` is a known non-canonical alias of `xss` (pick one that `normalize_vuln_class` maps to `xss`; verify the mapping exists first); assert the alias class receives >1 coverage slot (`_allowance(alias) == COVERAGE_SLOTS_HIGH_VALUE`). If no alias of a high-value class exists in `_CANON_ALIASES`, note that and assert the property via a temporary monkeypatched alias instead — do not invent a catalog entry.

**Risk.** Low. `normalize_vuln_class` is already the canonical path; adding it to a read-only comparison cannot change canonical inputs' behavior.

---

## FF-4 — scheme-less `--target-base` → normalized run, not silent zero-hunt

**Files:** `agent/fingerprint.py` (`target_url`, where `AMATERASU_TARGET_BASE` is read) OR `agent/orchestrator.py:371` (`_host_seed_url`) — whichever is the single point the base becomes a seed URL · test alongside that unit

**Root cause.** `_looks_like_url` (PB3) correctly rejects a scheme-less URL (`localhost:3000/` → no scheme/netloc). Because `push` is the single choke-point, a scheme-less `--target-base` makes **every** seed lead for that host fail the guard → the host hunts nothing, silently. The eval and docs always pass a full `http://…`, so this is latent — but a scheme-less value should fail loudly or self-correct, not vanish.

**Design decision (recommended: normalize + warn).** Two options:
- **(a) normalize** — if the base has no scheme, prepend `http://` and log a one-line warning. Preserves the run, matches obvious user intent (loopback targets are HTTP), zero behavior change for the always-schemed eval/docs path. **Recommended.**
- (b) hard error at CLI parse — explicit but aborts an otherwise-recoverable run.

Go with (a). Keep `_looks_like_url` **strict** — the fix belongs at the base-ingest point, not the guard (the guard must still reject genuine garbage).

**Fix.** At the point that reads `AMATERASU_TARGET_BASE` and builds the base URL (locate it: `target_url` in `agent/fingerprint.py`, reached via `_host_seed_url` at `orchestrator.py:376`), if the resolved base lacks a scheme (`urlsplit(base).scheme not in ("http","https")`), prepend `http://` and emit a warning (print/log, and an `elog` event if one is in scope there). Then proceed. Confirm the normalized base flows into every produced seed so `_looks_like_url` now accepts them.

**Test.** With `AMATERASU_TARGET_BASE="localhost:3000"` (scheme-less), assert `_host_seed_url(host)` (or `target_url(host)`) returns a `http://localhost:3000/…` URL that passes `_looks_like_url`, and that a warning was surfaced. Also assert the already-schemed path (`http://localhost:3000`) is unchanged.

**Risk.** Low-medium — this is the one fix touching the seed path. Keep it a pure prefix-if-missing; do not alter schemed inputs. Full agent suite must stay green (the eval path uses a schemed base, so it exercises the unchanged branch).

---

## FF-5 — dedicated most-recent-reject test (closes T3)

**Files:** test-only, `eval/tests/test_miss_report.py` (no `eval/miss_report.py` change)

**Root cause.** PB1c changed the reject selection `vc_rejects[0]` → `vc_rejects[-1]` (miss_report.py:34) for consistency with `vc_verdicts[-1]`, but no test distinguishes first-vs-last. The behavior is correct and locked by inspection; T3 is purely the missing assertion.

**Design.** Test-only. Add a case with **two** `candidate-rejected` events for the same class carrying different `reason`s; assert the reported reason is the **last** one.

**Fix (test).**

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

(Match the real event `type`/`detail` shape and `categorize_misses` signature the existing tests use — read the file for the reject-event key names before writing.)

**Risk.** None — test-only.

---

## Execution / ordering

Independent fixes; suggested order groups the pivots.py changes:

1. **FF-1** (pivots.py `pop_wave` + T4 tests) — highest value, land first.
2. **FF-3** (pivots.py `_allowance` normalize + test) — same file, land with/after FF-1.
3. **FF-2** (orchestrator.py loop_detected value + test).
4. **FF-4** (fingerprint/seed base normalize + test) — the seed-path change, isolate it.
5. **FF-5** (miss_report reject test) — test-only.

One commit per FF (5 commits), each with its own TDD RED→GREEN and a **foreground** full-suite (`python3 -m pytest agent/tests -q`, plus `eval/tests -q` for FF-5) green before commit. Final gate: full `agent/tests` + `eval/tests` green; then this branch fast-forwards / merges to `main` the same way Phase B did.

## Self-review

- **Coverage:** every final-review Minor (#1-#4) + carried T3/T4 mapped to an FF with root cause, file:line, fix, and test. ✅
- **Placeholder scan:** FF-3/FF-4/FF-5 each say "verify the mapping/shape/location exists before writing" — concrete read-the-existing-code instructions against real symbols (`normalize_vuln_class`, `AMATERASU_TARGET_BASE`, `categorize_misses`), not TBDs. ✅
- **Determinism / generic:** all pure code, no LLM, no scope/promote/ROE touch, no Juice-Shop coupling; width=1 anchor and `wave.run_wave` untouched. ✅
- **The load-bearing one:** FF-1 converts the reserve from budget-headroom-luck to guaranteed-and-tested, and its test #1 is exactly the width=4 × high-value assertion T4 was missing. ✅
