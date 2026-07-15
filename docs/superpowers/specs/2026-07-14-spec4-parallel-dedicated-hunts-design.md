# Spec 4 (detailed) — Parallel Dedicated Hunts + LLM Director

**Date:** 2026-07-14
**Status:** Approved for planning
**Parent design:** `2026-07-14-vuln-class-breadth-design.md`
**Depends on:** Spec 2 (wider vocabulary) + Spec 3 (breadth quota) — both merged on
`feat/vuln-class-breadth`. Spec 4 CONSUMES the Spec-3 worklist (diversity-pop, quota,
always-on) as-is; it does not change selection.
**Enables:** Spec 5 (skill injection) — the per-class dedicated sub-agent is the
vehicle Spec 5's full-skill injection rides on. Spec 4 ships the seam; Spec 5 fills it.
**Out of scope:** the section-aware skill loader + skill enrichment (Spec 5); new vuln
classes / rule enrichment (Spec 2); the quota mechanism (Spec 3).

---

## 1. Goal

Two things, in one architecture:

1. **Cut hunt wall-time** by running the hunt as **N concurrent dedicated per-class
   sub-agents** instead of one blocking lead-at-a-time loop. `run_agent` /
   `run_hunt` is a blocking `provider.complete` call (network to DeepSeek/claude CLI)
   — I/O-bound, therefore genuinely parallelizable. Today ~76min/run, sequential.

2. **Add bounded autonomy** via a two-tier orchestration: deterministic code fans out
   the parallel per-class agents (the mechanism stays code, `--mock`-safe, testable),
   and an **LLM director** — the existing Strategist, elevated — reviews each wave's
   findings + memory + theory and steers the next wave (reprioritize classes, spawn
   extra sub-agents, author a targeted lead/chain, deepen a strong candidate, drop
   dead classes). Autonomy lives in the *steering*; determinism stays in the *dispatch*.

The unit of "focus" is the **vuln-class**: each concurrent worker is a dedicated
single-class hunter. That single-class invariant is what makes Spec 5's full-skill
injection affordable (one agent, one skill, no prompt-budget competition).

## 2. Current state (2026-07-14, post Spec 2+3)

The hunt phase (`agent/orchestrator.py`):

- Outer loop over hosts, ranked, **sequential**.
- Per host: build `raw_items` (cve_seeds + ranked mined surface + suspected classes +
  always-on baseline), then a Spec-3 `pivots_mod.Worklist` with diversity-pop + quota.
- Inner loop: `while hunts < max_hunts: lead = worklist.pop()` — one lead at a time →
  analyst (deterministic RAG, cached per `(host, vuln_class)`) → `run_hunt(...)`
  (blocking `provider.complete`, multi-lap with `_on_lap` progress-gating) → parse
  verdict → optional senior consult → merge candidates/probes into the per-host `sd`
  (SubDomain state) → `sd.mark_tested(key)` → `mem_drain.drain()`.
- `hunts` is a **global** counter; `max_hunts` a **global** budget shared across hosts.
- Each lead already carries `vuln_class`; `run_agent` → `build_context(role,
  vuln_class)` already injects that class's persona + matching skill (head-cut at
  `SKILL_BUDGET_CHARS = 6000` — Spec 5 territory). So "dedicated per-class agent"
  *partially exists per-lead today* — it is sequential and skill-truncated.
- The Strategist (`strategist.py`) maintains a theory-of-target from memory + findings
  and, via `reflect` → `apply_theory_effects`, **advises** the worklist (pushes leads,
  pivots). It never dispatches concurrent agents and never acts at a wave boundary.

Known pending points in this exact region (folded into Spec 4, §7):
- `_seen` recompute duplicated 3× across the suspected/cve/root branches
  (orchestrator ~904-922) — Spec 3 final-review Minor #1.
- `unhunted` counter includes always_on baseline leads — Spec 3 final-review Minor #3.

## 3. Architecture — two tiers

```
hunt phase  (deterministic orchestrator — CODE)
  for host in ranked_hosts:                      # sequential, unchanged
      worklist = build_worklist(host)            # Spec-3 diversity-pop + quota + always-on
      WAVE LOOP  while hunts < max_hunts and worklist not empty:
          wave = pop_wave(worklist, width=W)     # W diverse leads, distinct vuln_class
          results = THREADPOOL.map(hunt_one_lead, wave)   # ═══ PARALLEL, pure workers
          for r in results:                      # main thread only:
              merge r into sd (candidates/probes/tested), account budget
          if director_enabled and budget_left:
              plan = strategist.direct_wave(host, sd.state, results, memory_recall)
              apply_wave_plan(plan, worklist, pending)     # reprioritize/spawn/deepen
      # host done → next host
```

**Tier 1 — deterministic fan-out (the mechanism).** The wave loop pops `W` diverse
leads and dispatches them concurrently. Each worker is a **pure function of its lead**:
it runs that lead's full multi-lap `run_hunt` chain against a *local* accumulator and
returns a result record. It does NOT mutate shared `sd`. The main thread merges all
`W` results in wave order after the pool joins → deterministic, ordered state writes,
**no lock required** (see §5). Cross-host stays sequential; the global `max_hunts`
budget is preserved (a wave is capped at `min(W, remaining_budget)`).

**Tier 2 — LLM director (the steering).** After each wave merges, the Strategist
reviews the wave's new findings + two-tier memory recall + its current theory and
returns a **WavePlan** for the next wave. Bounded by a `DIRECTOR_BUDGET` (§6). This is
the autonomy layer: it can redirect the partition, spawn extra dedicated sub-agents,
author a targeted lead/chain, or deepen a candidate — all expressed as effects applied
to the existing worklist/pending seam, never as an LLM taking over the control loop.

**Why parallelism is within-host, not cross-host.** Spec 3's quota/diversity operates
on a host's worklist; a wave = "pop W diverse leads" preserves the breadth guarantee
(each applicable class still gets its slot before any class deepens). Parallelizing
across hosts would fight the ranked host order and the global budget accounting.

## 4. Units & interfaces

| unit | file | responsibility |
|---|---|---|
| wave executor | `agent/wave.py` (NEW) | `run_wave(leads, hunt_one, width) -> list[result]` — ThreadPool over pure workers, deterministic merge order, width-1 ≡ sequential |
| pure lead worker | `agent/orchestrator.py` (`hunt_one_lead`, extracted) | run one lead's analyst+run_hunt chain against a LOCAL accumulator; return a result record; NO `sd` mutation |
| worklist wave pop | `agent/pivots.py` (`Worklist.pop_wave(width)`) | pop up to `width` leads of DISTINCT vuln_class (diversity-preserving); falls back to fewer when the worklist is thin |
| director | `agent/strategist.py` (`direct_wave`) | LLM review of wave results + memory + theory → `WavePlan`; bounded; None/mock → no-op |
| wave-plan effects | `agent/strategist_effects.py` (`apply_wave_plan`) | translate a WavePlan into worklist/pending effects (reprioritize, spawn dedicated lead, deepen), scope-gated |
| dedicated-skill seam | `agent/dispatch.py` (`run_agent(..., dedicated=False, skill_budget=None)`) + `agent/personas.py` (`build_context(..., dedicated=False, budget=None)`) | thread a per-agent skill-budget hook; Spec 4 ships it wired to today's 6000 loader (no behavior change); Spec 5 fills it |
| config | `agent/config.py` | `HUNT_WAVE_WIDTH` (default 4), `DIRECTOR_BUDGET` formula, `HUNT_WAVE_CAP` per host |
| `_seen` helper | `agent/orchestrator.py` (`_dedup_seen`) | fold the 3× duplicated recompute into one helper (Spec 3 Minor #1) |

## 5. State model — pure workers, no lock

The parent design floated "per-host state writes serialized by a lock." This spec uses
a stronger, simpler model instead: **workers never touch shared state.**

- `hunt_one_lead(lead, ctx)` receives an immutable snapshot of what it needs
  (fingerprint tech, probe_memory read-only copy, session, briefing) and returns a
  result record: `{lead_key, verdict, candidates_delta, probes_delta, turns_used,
  consult_request?, carry}`. It runs the full multi-lap chain locally.
- The **multi-lap progress-gate** (`_on_lap` today reads `sd.state["candidates"]` to
  decide whether a lap earned another lap) is refactored to be **worker-local**: the
  worker tracks its own candidate delta across laps and gates on that, not on shared
  `sd`. This is the one non-trivial refactor and the core correctness unit.
- After the pool joins, the **main thread** applies every result to `sd` in wave order:
  merge candidates/probes, `mark_tested`, persist inflight, `mem_drain.drain()`,
  account `hunts += len(results)`. Deterministic regardless of completion order.
- **Senior consult** requested by a worker is NOT run inside the worker (consult is
  itself an LLM call + has its own budget/shadow/ledger). A worker that hits a consult
  moment returns a `consult_request`; the main thread runs consults sequentially after
  the merge (preserving `consult_budget`, shadow, ledger semantics unchanged).

This gives determinism (ordered merge), safety (no torn writes), and testability (a
worker is a pure function — trivially unit-tested with a FakeProvider).

## 6. Director — bounded autonomy

- **Entry:** `strategist.direct_wave(host, state, wave_results, memory_recall) ->
  WavePlan | None`. Reuses the Strategist's existing theory + `MODEL_HEAVY`-ish tier;
  runs at most once per wave.
- **WavePlan shape (data):**
  `{reprioritize: [vuln_class...], drop: [vuln_class...], spawn: [{vuln_class, url,
  param, rationale}...], deepen: [lead_key...], direct_lead: {vuln_class, url, param,
  chain_note} | None}`. All fields optional; empty plan = no change.
- **"Act directly" is bounded:** `direct_lead` is a *hand-authored lead/chain* the
  director wants hunted — it is pushed to the worklist as its own dedicated agent on
  the next wave. The director NEVER runs an inline hunt loop; the actual hunting always
  flows through the deterministic dispatch. This keeps the token/latency profile
  predictable and the control flow deterministic.
- **Budget:** `DIRECTOR_BUDGET = max(1, ceil(len(hosts)/3))` steering calls per run,
  plus a per-host `HUNT_WAVE_CAP` bounding wave count so a single host cannot spin the
  director indefinitely. On budget exhaustion the wave loop **degrades to pure Spec-3
  worklist order** (no director) — never blocks, never errors.
- **Mock / disabled:** `strategist is None` or `--mock` → `direct_wave` is never called
  → the wave loop runs pure Spec-3 order → identical to Spec-4-without-director. This
  is the regression anchor and keeps `--mock` deterministic at $0.
- **Safety unchanged:** every director-spawned or director-authored lead is pushed
  through the SAME scope-gated `Worklist.push` / `pending` seam (fail-closed). The
  director cannot introduce an out-of-scope lead; the pre-dispatch gate and post-PoC
  audit are untouched.

## 7. Folded-in pending self-review points

Spec 4 rewrites the worklist-build + hunt-loop region, so these land with it (not as
separate churn):

1. **`_seen` recompute duplicated 3×** (orchestrator ~904-922, Spec 3 Minor #1) →
   extract `_dedup_seen(raw_items)` helper; the suspected/cve/root branches call it.
2. **`unhunted` counter includes always_on baseline** (Spec 3 Minor #3) → exclude
   `case == "always_on"` from the unhunted tally so `session_end` reporting is honest.
3. **State-write serialization** — resolved by the pure-worker model (§5), documented
   there; no lock introduced.

No unrelated refactoring beyond the region Spec 4 already touches.

## 8. Spec 4 ⇄ Spec 5 seam

- Spec 4 establishes the invariant **one wave slot = exactly one vuln_class** and tags
  each concurrent dispatch `dedicated=True`.
- It threads a `skill_budget` hook through `run_agent` → `build_context` →
  `load_skill`. **Spec 4 ships it wired to today's `SKILL_BUDGET_CHARS = 6000`
  head-cut loader — zero behavior change.**
- **Spec 5 fills the hook**: section-aware loader + `SKILL_BUDGET_CHARS_DEDICATED`
  (16–20k) for `dedicated=True` agents. Because a dedicated agent is single-class, the
  larger budget carries nearly the whole (prioritized) skill without competing with
  other skills.
- Spec 4 tests the seam structurally: a dedicated dispatch's injected context contains
  exactly its one class's skill and no other class's skill.

## 9. Testing

- **Wave executor** (`test_wave.py`): width-1 ≡ today's sequential result
  (regression); width-N over a FakeProvider with staggered/reordered returns yields a
  merge order == wave order (deterministic); a worker exception isolates to its lead
  (others still merge).
- **Pure-worker isolation:** concurrent leads do not corrupt `sd` — assert the
  merge-after invariant (workers return deltas; `sd` mutated only on the main thread);
  worker-local lap-gating reproduces today's progress-extension decision for a single
  lead.
- **Director** (`test_strategist_director.py`): `direct_wave` bounded to
  `DIRECTOR_BUDGET`; `strategist is None` / `--mock` → zero director calls and pure
  Spec-3 order; a returned WavePlan reprioritizes / spawns / deepens as asserted; a
  director-spawned lead is scope-gated (out-of-scope spawn refused).
- **Seam:** `build_context("hunt", cls, dedicated=True)` carries exactly the `cls`
  skill; `dedicated=False` path byte-identical to today.
- **Folded fixes:** `_dedup_seen` unit test; `unhunted` excludes always_on.
- **No-regression:** existing hunt-loop / quota (Spec 3) / strategist / personas
  suites green; a width-1 + director-off full run reproduces the pre-Spec-4 trace.

## 10. Risks & mitigations

- **Thread-safety of `provider` / MCP clients under concurrency** → workers each get
  their own request; the provider `complete` is stateless per call. If a provider/MCP
  client is not thread-safe, the pool falls back to width-1 (config) — correctness
  preserved, only speed lost. Verified per-provider in the plan.
- **Non-determinism from parallel completion order** → eliminated by merge-after-join
  in wave order (§5); tests assert order-independence.
- **Director cost creep** → hard `DIRECTOR_BUDGET` + per-host `HUNT_WAVE_CAP` +
  degrade-to-pure-worklist on exhaustion; `--mock` = zero calls.
- **Global budget accounting under waves** → a wave is capped at `min(W,
  max_hunts - hunts)`; `hunts` incremented once per merged result on the main thread
  (never inside a worker) → no double-count, no overrun.
- **Refactor risk in worker-local lap-gating** → this is the one subtle unit; covered
  by a dedicated test that pins today's single-lead progress-extension behavior before
  the refactor (characterization test), then holds it after.

## 11. Design philosophy compliance

- **Deterministic-first:** dispatch, wave selection, merge, budget accounting, scope
  gate all code. The ONLY LLM judgment added is the bounded director review (and it
  degrades to pure code on budget exhaustion).
- **Injectable deps / `--mock`:** the ThreadPool runs FakeProvider deterministically;
  director disabled under mock; width-1 reproduces sequential.
- **Fail-closed safety unchanged:** scope gate, ROE, post-PoC audit untouched;
  director leads go through the same gated push.
- **Grounded autonomy:** the director steers from memory + findings + KB-grounded
  theory (Spec 2/reasoning overlay), not free invention.

## 12. Success criteria

- Wall-time per run drops materially vs the Spec-3 sequential baseline (parallel foci).
- Width-1 + director-off is byte-equivalent to the pre-Spec-4 hunt trace (safe default).
- The director, within budget, demonstrably redirects a wave (test + one real-run
  trace showing a spawned/deepened class that the pure worklist would not have reached
  as early).
- The dedicated-skill seam is in place and tested, so Spec 5 is a drop-in payload.
- No regression in false-positives (stays 0) or scope safety; Spec-3 quota/diversity
  preserved (a wave is a diverse pop).

## 13. Explicit non-goals

- No section-aware skill loader / skill enrichment (Spec 5) — only the seam.
- No new vuln classes or rule changes (Spec 2).
- No change to the Spec-3 quota/diversity/always-on selection (consumed as-is).
- No cross-host parallelism (hosts stay ranked + sequential; the global budget and
  ranked order depend on it).
- The director does NOT run an inline hunt loop or send attack traffic itself — it
  authors leads that the deterministic dispatch hunts.
