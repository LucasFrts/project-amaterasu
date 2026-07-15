# Reasoning telemetry + data-driven XSS fix + width=4 + alias dedup — design

**Date:** 2026-07-15
**Branch:** feat/vuln-class-breadth (continues; merged arc already on main @ 30cff16)
**Origin:** post-merge Tier-B eval hit 23% (broke the 13% plateau) but exposed
`xss 0% (0/5)`, alias double-counting (`sqli`/`sql-injection`, `rce`/`rce-injection`),
and no way to see *why* the agent missed expected vulns. See
`eval/results/2026-07-15-juice-shop.md` and memory `project_vuln_class_breadth`.

## Goal

One spec, five dependency-ordered pillars, that (a) makes the agent's reasoning
observable so we can see *why* a bug was missed, (b) turns that observability on the
current XSS gap and fixes what the data actually shows, (c) unlocks the width=4
parallel hunt, and (d) removes alias double-counting that corrupts the metric.

**Non-goal:** blindly enriching the XSS skill. It is already 429 lines / 26 sections —
0/5 is NOT a content-thinness problem. The fix must be driven by the miss diagnosis,
not assumed. (Honors `feedback_generic_over_juiceshop`: generic agent improvements;
JS-specific logic only in the quarantined eval adapter.)

## Success criteria

- Alias classes collapse: a single canonical `vuln_class` everywhere (state,
  scorecard, `EMITTED_CLASSES`); `sqli`≡`sql-injection`, `rce`≡`rce-injection`.
- After any run, a miss report categorizes each un-exploited expected challenge as
  not-seen / seen-not-dispatched / dispatched-no-candidate / candidate-rejected, with
  the captured hunter reasoning attached — no re-LLM guessing.
- The XSS 0/5 has a named root cause (from the miss report on THIS run's events) and a
  targeted fix landed against it.
- `HUNT_WAVE_WIDTH` default = 4, with the four width>1 correctness gaps closed and
  width=1 retained as the byte-equivalent regression anchor.
- Full agent suite green; a fresh Tier-B eval run measures the combined effect.

---

## P1 — Alias canonicalization (deterministic)

**Problem.** `vuln_class` is emitted in multiple spellings. `agent/personas.py:18
_SKILL_ALIASES` resolves aliases for *skill lookup* only; the stored/emitted class is
not canonicalized, so the scorecard and `state.confirmed` show `sqli` and
`sql-injection` (and `rce`/`rce-injection`) as separate classes. This inflates class
counts and splits impact-rate denominators.

**Design.**
- Single source of truth: `agent/vuln_catalog.py` gains `normalize_vuln_class(vc: str)
  -> str` returning the canonical class (backed by the existing `CATALOG` keys +
  an explicit alias map merged from `_SKILL_ALIASES`). `personas._SKILL_ALIASES`
  becomes a thin re-export so there is ONE map, not two.
- Apply `normalize_vuln_class` at every emission/storage point where a `vuln_class`
  string is set from a rule or an LLM reply: `endpoint_matrix._raw_classes` output,
  `personas.skill_dir_for` input, the hunt/triage lead construction, and the
  candidate/confirmed writers in `orchestrator.py`.
- `EMITTED_CLASSES` (endpoint_matrix.py:50) recomputed from the canonical output of
  `_raw_classes` so the reachability guard and the emitted set can't drift.

**Test.** New `test_vuln_class_canonical.py`: (a) `normalize_vuln_class` idempotent and
maps every alias to a `CATALOG` key; (b) a consistency test asserting
`EMITTED_CLASSES == {normalize(c) for c in every class _raw_classes can emit}` — this
is the deferred `EMITTED_CLASSES`-vs-`_raw_classes` guard.

**Why first.** A clean, de-duplicated metric is a precondition for P3 (miss report) and
for trusting the next eval delta.

---

## P2 — Reasoning capture (telemetry B) — generic, `agent/`

**Problem.** `events.jsonl` records `hunt_verdict`/`decision`/`hypothesis` but not the
*substance* of why a lead produced no candidate. We can see that XSS was hunted and
produced nothing; we can't see what was tried or why it stopped.

**Design.**
- Extend the `hunt_verdict` (and `auth_hunt` verdict) event payload with structured,
  already-available fields the hunter reply contains:
  `payloads_tried: list[str]`, `surface_reached: bool` (did a probe actually hit the
  intended endpoint/context), `why_no_candidate: str`, `why_stopped: str`
  (budget_exhausted / no_progress / blocked / confirmed). These are parsed from the
  existing hunt reply structure — NO new LLM call, NO new phase.
- Thread-safe emit: `agent/telemetry.py` `emit()` guards the append with a
  `threading.Lock` so concurrent worker threads (P5, width>1) cannot interleave a
  half-written JSONL line. Append is already atomic-ish per-write; the lock makes it
  correct under real concurrency and is the concrete close of width=4 IMPORTANT-b's
  telemetry surface.
- Redaction (session secrets) already runs in `emit`; the new string fields pass
  through the same redactor.

**Test.** `test_telemetry_reasoning.py`: a fake hunt reply with payloads + a stop
reason serializes those fields into the event; a concurrency test spawns N threads
emitting and asserts every line is valid JSON (no interleave).

---

## P3 — Miss-analysis report (telemetry A) — eval-side, quarantined

**Problem.** Nothing correlates "expected challenge" against "what the agent did on
that surface." The eval oracle knows the expected/solved set; the events know the lead
lifecycle. No one joins them.

**Design.**
- `eval/miss_report.py`: input = the run's `events.jsonl` + `state.json` + the eval
  oracle's expected/solved challenge list (already fetched by `run_eval`). For each
  expected challenge NOT solved, walk the events to reconstruct the matching lead(s) by
  endpoint/vuln_class and categorize the miss:
  - **not-seen** — no surface item / lead ever covered that endpoint+class.
  - **seen-not-dispatched** — lead existed but the breadth quota / budget never hunted
    it.
  - **dispatched-no-candidate** — hunted (dedicated skill injected) but `hunt_verdict`
    was no_candidate; attach P2 reasoning (`payloads_tried`, `why_no_candidate`).
  - **candidate-rejected** — a candidate was raised but the validator/7-Q gate rejected
    it; attach the rejection reason.
- Output: `eval/results/<date>-juice-shop-misses.md` — a table (challenge | class |
  category | reason/reasoning) plus a per-category rollup so the dominant failure mode
  is obvious.
- No re-LLM: the report only reads captured data. (If P2 fields are absent — e.g. a run
  predating P2 — the category still resolves from lifecycle events; the reasoning column
  shows `—`.)
- Wire `run_eval` to call it at the end of a run (after the scorecard), non-fatal on
  error (a report bug must never fail a measured run).

**Test.** `test_miss_report.py`: synthetic events+oracle exercising all four categories
→ asserts correct categorization and that a P2-less event degrades to `—` not a crash.

**Generic note.** The lifecycle categorizer (`not-seen`…`candidate-rejected`) is generic
and could later feed a non-eval "unclosed leads" summary in `cost_report`; that
extension is out of scope here. The expected-vs-solved diff needs an oracle, so it stays
eval-side.

---

## P4 — Data-driven XSS fix

**Problem.** `xss 0% (0/5)` with a 429-line skill. Root cause unknown.

**Design.**
- **Diagnose first.** Run P3 (`miss_report.py`) against THIS run's already-captured
  `events.jsonl` (targets/localhost/localhost/events.jsonl, 631KB) for the five XSS
  challenges (api-only-xss, client-side-xss-protection, dom-xss, reflected-xss,
  bonus-payload). The miss category dictates the fix — do NOT pre-commit to a fix:
  - not-seen / seen-not-dispatched → dispatch/quota problem (the XSS leads aren't
    reaching a hunt). Fix in `endpoint_matrix`/breadth-quota, not the skill.
  - dispatched-no-candidate + payloads show raw `<script>` in a JS/attribute context →
    payload context-awareness gap. Port the context-breakout payloads from
    `recon-skills/redteam/hunt-xss/SKILL.md` into `skills/xss-hunting/SKILL.md`; RAG
    re-ingest.
  - dispatched-no-candidate + `surface_reached=false` → the probe never rendered
    (SPA/DOM-XSS needs the browser). Route DOM/client-side XSS through the vision
    browser verification path.
- Land the single targeted fix the data supports. If P2 fields are too sparse on the
  old run to disambiguate, add the fix hypothesis as a small experiment and let the
  post-implementation eval + fresh miss report confirm.
- Re-ingest RAG (`rag.build ingest`) ONLY if skill text changed.

**Test.** Depends on the chosen fix; at minimum a unit that the XSS lead for the
diagnosed endpoint is dispatched with the expected (possibly browser) path, and — if
skill content changed — that the new payloads are present and indexed.

**Explicitly deferred until diagnosis:** which of the three fixes lands. The spec
commits to the *method* (diagnose → targeted fix), not a guessed remedy.

---

## P5 — width=4 enablement + flip default

**Problem.** Spec 4 shipped `HUNT_WAVE_WIDTH=1` (byte-equiv to sequential); two
IMPORTANT correctness gaps bite only at width>1, so 4 is opt-in.

**Design — the four fast-follows, then flip.**
1. **Concurrency smoke** — a real (non-mock) test that runs a width-4 wave against
   in-process fakes exercising concurrent MCP/provider/session + telemetry emit (P2's
   lock). Asserts no interleaved events, no shared-state corruption, all workers return
   deltas. Closes IMPORTANT-b.
2. **Candidate-delta lap gate** — replace the worker-local flat `NO_PROGRESS_CAP`
   counter with the spec-§5 candidate-delta gate (stop a lead when it stops producing
   *new candidates*, not on a flat probe counter that can truncate a promoting lead) +
   a characterization test proving a promoting lead is not cut. Closes IMPORTANT-a.
3. **Director outcomes** — wire the real per-wave outcome (candidates found / promoted
   this wave) into `strategist._wave_outcomes` so `direct_wave` reprioritizes on real
   results, not blind.
4. **loop_detected single-emit** — dedup the `loop_detected` signal to one emit.
- **Flip** `config.HUNT_WAVE_WIDTH` default `1 → 4`. Keep an explicit width=1
  regression test as the byte-equivalent-to-sequential anchor (do NOT delete it).

**Test.** The concurrency smoke + candidate-delta characterization above; existing
width=1 anchor stays green; director-outcome unit; loop single-emit unit.

**Why last.** Needs P2's thread-safe emit; and we want the metric clean (P1) and the
diagnosis loop (P2/P3) in place before scaling parallelism, so a wider run is
observable.

---

## Execution order & phasing

`P1 → P2 → P3 → P4 → P5`. Natural two-phase split for the implementation plan:
- **Phase A (diagnose + clean):** P1, P2, P3. Produces a clean metric + the miss
  report; can be run on the existing eval events immediately.
- **Phase B (act):** P4 (fix XSS per diagnosis), P5 (scale to width=4). Then a fresh
  Tier-B eval measures the combined delta vs 23%.

writing-plans may split this into per-pillar tasks (TDD each). Each pillar is
independently testable and merges the whole branch green.

## Risks

- P4's fix is diagnosis-dependent; the spec deliberately does not name it. If the old
  run's events lack P2 richness, disambiguation may need a short P2-instrumented probe
  run before P4 lands — acceptable, cheap (localhost, `--egress off`).
- P5 width=4 real thread-safety beyond telemetry (provider/session) is covered by the
  smoke against fakes; a live provider race could still surface in a paid run — the flip
  keeps width=1 as an instant rollback (env override) if a live run misbehaves.
- Scope is large (5 pillars). Mitigation: strict dependency order + phase A/B split so
  value (clean metric + diagnosis) lands even if phase B slips.
