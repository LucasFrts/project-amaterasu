# Spec 3 (detailed) — Breadth-Quota Selection & Promising-Lead Depth

**Date:** 2026-07-14
**Status:** Approved for planning
**Parent design:** `2026-07-14-vuln-class-breadth-design.md`
**Depends on:** Spec 2 (the wider class vocabulary this spec unstarves). Spec 1
recommended for the metric, not a hard dep.
**Out of scope:** parallel/concurrent hunts (Spec 4); skill content + injection
(Spec 5); the matching rules themselves (Spec 2). This spec only changes *selection
order, depth policy, and the width caps* — not *which classes exist* or *concurrency*.

---

## 1. Goal

Make the wider vocabulary Spec 2 produces actually get hunted, while letting a
genuinely promising lead deepen instead of being cut off for breadth. Three moves:

1. **Breadth quota (the core):** each applicable vuln-class gets ≥1 lead before any
   class takes a 2nd — killing the injection/auth dogpile that pinned the eval at 13%.
2. **Promising-lead depth:** a lead the hunt LLM judges promising keeps going (more
   laps / a preempting re-pop), so breadth coverage never starves a live thread.
3. **Calibrated width caps + always-on wiring:** raise the three width caps so both
   breadth and depth fit, and finally wire the `always_on_leads` baseline (deferred
   from Spec 2) into the worklist — carried by the quota's ordering, not a priority
   hack.

## 2. Current state (what we change)

The per-host hunt loop (`agent/orchestrator.py` ~L940) pops a `pivots.Worklist`
best-first until the global `hunts >= max_hunts`:

```
while hunts < max_hunts:
    lead = worklist.pop()      # min-heap: lowest priority (= best score) first
    ...                        # analyst → hunt; laps run INSIDE one dispatch
    hunts += 1                 # ONE budget unit per popped lead (not per lap)
```

- **`pivots.Worklist`** (`agent/pivots.py:40`) is a pure min-heap. `pop()` returns the
  global best. No notion of class coverage → tier-1 (injection/auth) leads, scored
  highest, fill every slot; tier-2 classes (xss/idor/file-upload) never pop.
- **Depth already exists and is cheap:** the `_on_lap` progress-gate (orch ~L980) lets
  a lead earn extra laps while it keeps promoting candidates (`_last_lap_made_progress`
  → `True`), bounded by `NO_PROGRESS_CAP=5` stalls and `HUNT_LEAD_LAP_CAP=6`. All laps
  of one lead cost a **single** `hunts` unit. So depth-on-promising does not compete
  with breadth budget — the two are orthogonal.
- **Three width caps throttle the vocabulary at the source** (`agent/config.py`):
  `SPECIALIZED_PER_HOST=3` (suspected sliced top-3, orch:862), `MATRIX_CLASSES_PER_ENDPOINT=4`,
  `HUNT_SURFACE_BUDGET_CAP=25`.
- **Always-on baseline is data-only** (`vuln_catalog.always_on_leads`, Spec 2 Task 1);
  its worklist wiring was reverted (commit `65c6861` → `ea80c35`) because appending it
  with no quota caused two real regressions (a cross-host spawned lead starved; the
  analyst computed 4×) plus a priority-floor hack (`max(priority,0)+0.1`).

## 3. Design philosophy fit

- **Deterministic-first.** The quota is a deterministic ordering over the heap — pure
  code, no LLM judgment. The only LLM input is the *depth* signal (the hunt's own
  `continue`/progress status, which already exists).
- **Additive, no regression to depth.** The quota changes *order*, never *how far a
  live lead may run*. Promising leads are explicitly protected (§5).
- **Injectable / testable.** Diversity-pop is unit-tested on `Worklist` directly with
  synthetic leads; no network, no provider.

## 4. Part A — diversity-pop in `Worklist` (breadth quota)

### 4.1 Mechanism

`Worklist` gains a served-classes set and a coverage-aware `pop()`:

`QUOTA_EXEMPT_CASES = {"cve", "pivot"}` and coverage state live on the `Worklist`:

```python
class Worklist:
    def __init__(self, seeds, *, is_tested, in_scope, diversity=True):
        ...
        self._served: set[str] = set()      # vuln_class values already given a lead
        self._diversity = diversity

    def pop(self) -> Lead | None:
        if not self._heap:
            return None
        if not self._diversity:
            return heapq.heappop(self._heap)          # exact old min-heap order
        # PREEMPTION: a lead whose CASE is in QUOTA_EXEMPT_CASES = {"cve","pivot"}
        # bypasses breadth coverage and pops best-first AMONG EXEMPT LEADS — even if
        # a more-negative-priority COLD seed sits at the heap root. ("cve" = confirmed
        # CVE, impact-first must not defer; "pivot" = lead spawned mid-hunt from a
        # live signal, §5.2.) Scan the WHOLE heap, not just heap[0]: a high base
        # impact_weight already yields a very negative priority, so an exempt lead
        # is often NOT the root — checking only the root would let a cold high-impact
        # seed permanently block preemption. Keys on `case`, never absolute priority.
        exempt = [l for l in self._heap if l.case in config.QUOTA_EXEMPT_CASES]
        if exempt:
            chosen = min(exempt, key=lambda l: l.priority)
            self._heap = [l for l in self._heap if l is not chosen]   # identity-safe
            heapq.heapify(self._heap)
            self._served.add(chosen.vuln_class)
            return chosen
        # COVERAGE PHASE: if any lead's class is unserved, pop the BEST such lead
        # (best-class-first). Otherwise fall through to global best (depth phase).
        unserved = [l for l in self._heap if l.vuln_class not in self._served]
        if not unserved:
            lead = heapq.heappop(self._heap)
            self._served.add(lead.vuln_class)
            return lead
        chosen = min(unserved, key=lambda l: l.priority)   # best of unserved classes
        self._heap = [l for l in self._heap if l is not chosen]   # identity-safe remove
        heapq.heapify(self._heap)
        self._served.add(chosen.vuln_class)
        return chosen
```

- **Coverage-first, best-class order.** While any class is unserved, `pop()` returns
  the highest-scoring lead of an unserved class. So real high-signal classes are
  covered first (they sort ahead), then always-on/low-signal classes, then depth.
- **Emergent round-robin.** After every class present has been served once, `_served`
  covers them all → `unserved` is empty → `pop()` reverts to pure best-first for the
  remaining budget (depth phase). No explicit rotation counter needed.
- **Empty class (`""`)** — root / unclassified crawled leads — is treated as one
  bucket like any other: it gets one coverage slot, then competes in depth.
- **Case-based exemption.** `config.QUOTA_EXEMPT_CASES = {"cve", "pivot"}` — a
  confirmed-CVE lead OR a live-spawned pivot pops best-first, never deferred behind a
  speculative always-on class. Two confirmed CVEs of the *same* placeholder class
  (`known-cve`) are both real findings, so neither may be starved by the breadth
  rotation (impact-first); a pivot is a lead the hunt just spawned from a positive
  signal, so it continues rather than yielding to cold breadth (§5.2).
- **Dynamic pushes are handled for free.** A pivot/theory lead pushed mid-hunt in a
  *new* class re-enters coverage; in a *served* class it goes to depth. `_served`
  persists across the host's whole hunt loop.
- **Cost.** `pop()` is O(n) in coverage phase (n = live heap size ≤ raised cap, tens of
  leads). Negligible vs a hunt dispatch. `diversity=False` restores the exact old
  min-heap for callers/tests that want it.

### 4.2 Where it plugs in

`agent/orchestrator.py` builds `pivots_mod.Worklist(seed_leads, ...)` once per host
(orch:911). Pass `diversity=True` (the default). No change to the `while hunts <
max_hunts` loop — it keeps calling `worklist.pop()`; only the pop *order* changes.

## 5. Part B — promising-lead depth (LLM-judged continuation)

Two independent depth guarantees, both already partly present, made explicit and
relaxed per the user directive ("let a promising lead continue; don't over-optimize
tokens now — the LLM source will be diversified to DeepSeek + local Ollama/Kimi").

### 5.1 In-dispatch laps (unchanged mechanism, relaxed bounds)

A popped lead already runs multiple laps under one `hunts` unit via `_on_lap`. This is
the primary "promising continues" path and the quota does **not** touch it. Relax the
bounds so a live thread genuinely runs:

- `NO_PROGRESS_CAP` 5 → keep (stall bound is about *no* progress, not depth).
- `HUNT_LEAD_LAP_CAP` 6 → **10** (a promising lead earns more laps before the hard
  ceiling).
- Rationale: laps only extend *while `_last_lap_made_progress` is True* (LLM promoted a
  candidate / found surface). A stalled lead still dies at `NO_PROGRESS_CAP`. So raising
  the ceiling spends turns only on leads the LLM says are paying off.

### 5.2 Cross-pop preemption (the pivot exemption in §4.1)

A promising lead that yields back to the heap must be able to preempt the breadth
rotation instead of waiting behind every unserved class. The deterministic marker for
"the hunt is actively on this" is `case == "pivot"`: `pivots.extract_pivots` /
`pivots.from_agent` build a lead **only** from a live positive signal during a
hunt — a reflected param (`_reflected_params` → xss), a SQL/stack error
(`_STACK_RE` → sqli), a traceback (`_TRACE_RE` → rce), a redirect location, or an
agent-proposed `pivots[]` entry. Every such lead already carries `case="pivot"` and
`signal=True`. Adding `"pivot"` to `QUOTA_EXEMPT_CASES` (§4.1) makes these leads pop
best-first the moment they enter the heap, so a hot thread continues instead of
yielding to cold breadth.

This keys on **case, not absolute priority**: a high base `impact_weight` already makes
a lead's priority very negative, so an absolute-priority threshold would wrongly treat
a plain high-impact seed as "promising" and preempt breadth for the very classes we
want covered. `case` distinguishes *spawned-from-live-signal* from *high-base-impact*
cleanly.

### 5.3 Why this satisfies the directive

- Breadth coverage happens on **cold, unproven** leads (priority ≥ 0) — exactly where
  we were previously dogpiling.
- A lead the hunt LLM is actively advancing either (a) stays in-dispatch across laps
  (§5.1), or (b) if it spawns a follow-up, that follow-up is a `case="pivot"` lead and
  preempts breadth (§5.2). Either way "promising continues."
- Token relaxation is bounded to *progress-gated* work, so cost tracks payoff even
  before the multi-provider (DeepSeek/Ollama/Kimi) split lands.

## 6. Part C — width caps + always-on wiring

### 6.1 Calibrated cap raise (`agent/config.py`)

With diversity-pop, budget is spent breadth-first, so caps must admit enough leads for
one-per-class **plus** depth headroom. Calibrated (not uncapped — safety ceilings stay):

| cap | now | new | why |
|---|---|---|---|
| `SPECIALIZED_PER_HOST` | 3 | **8** | suspected classes seeded per host; 3 truncated the vocabulary before the quota could rotate it. 8 covers the enriched tech+always-on class set for a host. |
| `HUNT_SURFACE_BUDGET_CAP` | 25 | **40** | a rich host's surface budget; 25 filled with tier-1 before tier-2 appeared. 40 gives coverage + depth room. |
| `MATRIX_CLASSES_PER_ENDPOINT` | 4 | 4 (keep) | already raised in Spec 2 for additivity; per-endpoint fan-out is orthogonal to per-host quota. |
| `HUNT_LEAD_LAP_CAP` | 6 | **10** | §5.1 promising-depth. |
| `HUNT_BUDGET_CAP` | 4000 | 4000 (keep) | global safety ceiling — untouched. |

These are the only tuning knobs; each cited to the behavior it unblocks. The global
`HUNT_BUDGET_CAP` safety ceiling is unchanged, so no run can exceed it.

### 6.2 Wire `always_on_leads` into the worklist (redo of reverted Task 4, correctly)

Re-apply the reverted `_append_always_on` wiring (`65c6861`) into all four worklist-
build branches (`seeded` / `elif suspected` / `elif cve_seeds` / `else` root) — **but
drop the two hacks it needed** because the quota now handles ordering:

- **DROP the `+0.1` priority floor.** Always-on classes (`security-misconfig`,
  `info-disclosure`, `cors`, `host-header`) are their own classes → diversity-pop gives
  each exactly one coverage slot, *after* real classes (which score higher and sort
  first). They are budget-reserved behind real leads **by ordering**, not by a floor.
  The starvation the floor guarded against is gone: a real lead is a distinct class and
  gets its own coverage slot too; coverage order is best-class-first.
- **KEEP the turn-budget mapping.** `hunt_max_turns(case="always_on")` still must not
  fall through to the full 40-turn budget — map `always_on` → `suspected` tiering at the
  call site (as `65c6861` did). This is correct and unrelated to the quota.
- **Dedup unchanged** — by the existing `(url, param, vuln_class)` worklist key.
- **Injectable seam.** `run()` gains `always_on: bool = True`; the four
  `_append_always_on` calls are guarded on it. Default-on in production and the
  dedicated wiring test; unit tests asserting an *orthogonal* property (cross-host
  drain, prompt-intel isolation, analyst dedup) pass `always_on=False` so the baseline
  noise doesn't perturb their exact counts. This is a genuine dep seam (a `--no-baseline`
  run mode is a natural future use), not a test-only flag.

### 6.3 The two real regressions from `65c6861` — resolved by design

- *Cross-host spawned lead starved:* caused by always-on leads outranking real leads in
  a scarce best-first budget. Under diversity-pop, real leads get their coverage slot
  first (higher score sorts ahead), so a real spawned lead is not displaced. The raised
  budget (§6.1) also removes the scarcity that made it visible.
- *Analyst computed 4×:* the analyst is cached per `(host, vuln_class)` (orch:958,
  `analyst_cache`). Four always-on classes = four *distinct* vuln_class values = four
  legitimate analyst computations — this is **correct**, not a regression, once those
  classes are genuinely hunted. The tests that asserted the old counts are updated in
  §7 to reflect the intended baseline coverage, not patched to hide it.

## 7. Testing

- **Diversity-pop unit (`pivots`):** synthetic heap with classes
  `{sqli×3, xss×1, idor×1}`; assert first 3 pops are `{sqli, xss, idor}` (one per class,
  best-class order) before any 2nd `sqli`; then depth phase is pure best-first. A
  `diversity=False` case asserts the exact old min-heap order (back-compat).
- **Case preemption:** a `case="pivot"` lead and a `case="cve"` lead each pop before an
  unserved-class cold lead (`case="seed"`), even when the cold lead's class is unserved;
  a plain high-impact `case="seed"` lead with a very negative priority does **not**
  preempt (proves preemption keys on case, not absolute priority).
- **Empty-class bucket:** `""`-class leads get one coverage slot, not starved and not
  privileged.
- **Always-on wiring:** every hunted host's worklist contains one lead per always-on
  class, deduped; no `+0.1` floor present; `hunt_max_turns(case="always_on")` returns
  the suspected-tier budget, not 40.
- **Cap calibration:** `compute_hunt_budget` / surface-band tests updated to the new
  `HUNT_SURFACE_BUDGET_CAP`; `SPECIALIZED_PER_HOST` slice test updated to 8.
- **Count-hardcoded tests (the 5 from `65c6861`):** each updated to its *intent*, not a
  brittle new count. Three test an orthogonal property → pass `always_on=False`
  (`test_cross_host_spawn_drains_and_is_hunted`, `test_hunt_prompt_carries_only_current_query_intel_not_full_run_history`,
  `test_memory_ingest_fires_once_per_analyst_cache_miss`) so their exact counts are
  restored. Two keep always-on on and assert the property, not the tally:
  `test_clean_probes_do_not_abort_a_rich_worklist` → `>= len(seed_surface)` (all real
  seeds still covered); `test_two_confirmed_cves_both_get_hunted` → both CVE ids appear
  in the hunt prompts (membership), which the confirmed-CVE exemption guarantees.
- **End-to-end (mock, `$0`):** a host with mixed tier-1/tier-2 suspected classes now
  produces ≥1 hunt per class in the mock provider's call log (the coverage guarantee),
  where before only tier-1 classes were dispatched.
- **No-regression:** full agent suite green; scope/ROE/7-Q untouched.

## 8. Units & interfaces

| unit | file | responsibility | deps |
|---|---|---|---|
| diversity-pop | `agent/pivots.py` `Worklist` | coverage-first pop + case-exempt preemption | none (pure heap + config const) |
| quota-exempt cases | `agent/config.py` `QUOTA_EXEMPT_CASES` | lead `case`s that bypass coverage (`{"cve","pivot"}`) | none |
| always-on seam | `agent/orchestrator.py` `run(always_on=True)` | guard the 4 `_append_always_on` calls | none |
| cap raise | `agent/config.py` | `SPECIALIZED_PER_HOST`, `HUNT_SURFACE_BUDGET_CAP`, `HUNT_LEAD_LAP_CAP` | none |
| always-on wiring | `agent/orchestrator.py` `_append_always_on` | append baseline leads to all 4 branches, no floor | `vuln_catalog.always_on_leads` |
| turn-budget map | `agent/orchestrator.py` hunt call site | `always_on`→`suspected` tiering | `config.hunt_max_turns` |

`Worklist(..., diversity=True)` is the only signature change; callers default to the
new behavior, tests can opt out with `diversity=False`.

## 9. Risks & mitigations

- **Coverage steals budget from a strong tier-1 lead on a tiny budget.** Mitigated:
  confirmed CVEs and live pivots preempt (§4.1); and cold tier-1 leads still sort first
  *within* coverage, so they are covered before tier-2 anyway. Only the *2nd..Nth*
  tier-1 lead of the same class waits — which is the intended anti-dogpile behavior.
- **Raised caps increase per-run cost.** Accepted per the user directive (token frugality
  relaxed now; multi-provider split later). Bounded by the unchanged `HUNT_BUDGET_CAP`
  global ceiling and the progress-gated lap extension.
- **Always-on leads add noise on hosts with rich real surface.** They pop *after* every
  real class (lower score) and carry the suspected turn-budget, so they consume the tail
  of the budget, not the head. On a budget-starved host they may not pop at all — which
  is correct (real surface first).
- **Preemption via `case` too broad/narrow.** `QUOTA_EXEMPT_CASES` only gates
  *preemption order*, never whether a lead is hunted, so a wrong set degrades ordering,
  not correctness. Unit-tested at the boundary (pivot/cve preempt; seed does not).

## 10. Explicit non-goals

- No concurrency / parallel foci (Spec 4).
- No new matching rules or classes (Spec 2 owns the vocabulary).
- No skill-content or injection change (Spec 5).
- No change to the 7-Q validate gate, scope gate, or ROE (safety invariant).
- Multi-provider LLM (DeepSeek/Ollama/Kimi) is *context* for the token relaxation, not
  built here — it is a separate future effort.
