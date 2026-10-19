# Agentic Swarm S5 — Data-driven Breadth Rebalance Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development or superpowers:executing-plans. Checkbox steps.

**Goal:** Stop low-converting classes (sqli/info-disc/idor) from dogpiling hunt budget while high-converting classes (xss, business-logic) starve — apply a telemetry-derived class-priority weight at lead ranking, deterministic and auditable.

**Architecture:** A deterministic class-weight table (from §2 telemetry) nudges the priority of a `Lead` at `make_lead` / rank time. Does NOT change which classes are eligible (scope/triage still decide that) — only their ORDER and floor, so a richer class isn't buried. No LLM.

**Spec:** `docs/superpowers/specs/2026-10-18-agentic-swarm-evolution-design.md` §2, §10 S5.

## Global Constraints

- Deterministic weight only; never an LLM call. (Design Philosophy)
- Must not change scope eligibility or total budget — only intra-host ordering + a floor for underserved high-ROI classes. (scope guard)
- Variance caveat: do NOT treat an eval delta as proof until a same-SHA re-run splits nondeterministic triage/hunt variance (per `impact_rate_regression_2026_10_17`). The weights are a priors table, validated later.

## Telemetry-derived weights (from §2, convert% = confirmed/total)

| class | convert% | weight intent |
|---|---:|---|
| xss | 38 | **boost** (underserved) |
| business-logic | 26 | **boost** (underserved) |
| account-takeover | 17 | slight boost |
| auth-bypass | 15 | neutral (already high volume) |
| sqli | 8 | **depth-cap** (dogpiles, caps on no_progress) |
| info-disclosure | 6 | **depth-cap** |
| idor | 5.6 | **depth-cap** |
| request-smuggling | — | **demote** (director thrash 29 reprio / 31 drop) |

## Review Focus

- **A boosted class with a lead present outranks a dogpile class** at equal base signal. → Task 1.
- **Weights never remove a lead** — a demoted class still gets hunted if budget remains. → Task 1.
- **Unknown class** → neutral weight (1.0), no crash. → Task 1.

---

### Task 1: Class-weight table + apply at ranking

**Files:**
- Modify: `agent/config.py` — add `CLASS_PRIORITY_WEIGHT: dict[str, float]` (boost >1, demote <1, default 1.0) with the §2 values.
- Modify: `agent/pivots.py` (`make_lead` priority computation) — multiply the priority contribution by `CLASS_PRIORITY_WEIGHT.get(norm_class, 1.0)`.
- Test: `agent/tests/test_class_rebalance.py`

- [ ] Step 1: Write failing test — two leads equal on base signal, classes `xss` vs `idor`; assert the `xss` lead sorts ahead after `make_lead`; assert an unknown class gets weight 1.0; assert a demoted class still produces a valid lead (not dropped).
- [ ] Step 2: Run → FAIL (no weighting).
- [ ] Step 3: Implement the table in config + apply in `make_lead` (one multiply on the existing priority formula; preserve the min-heap/negated-score convention).
- [ ] Step 4: Run → PASS; run `agent/tests/test_pivots.py` → still green.
- [ ] Step 5: Commit.

### Task 2 (optional, after a same-SHA eval): tune weights

- [ ] Only after a same-SHA Juice-Shop re-run (Tier B) confirms the depth→breadth split; adjust the table from measured convert-rate, not priors.

## Notes
- Keep weights mild (e.g. 0.6–1.5) so they nudge, not dominate — triage confidence + impact tier still lead the formula.
