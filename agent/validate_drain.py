"""Slice 1: validate-phase candidate drain.

`_validate_candidate` runs inline in the hunt loop, so candidates added after a
host's hunt budget is spent (or by auth_hunt / staged paths that were skipped)
sit in state["candidates"] forever — the run ends with `unvalidated_candidates`
> 0 and promotable findings never seen by the 7-Q gate. This drains every
residual candidate through the gate: ranked impact-first, deduped against
already-confirmed findings, and hard-capped so it can never reintroduce a token
blowup. Pure orchestration over injected seams (fail-safe per candidate)."""
from __future__ import annotations

from amaterasu.agent import rank as rank_mod

# Hard ceiling on candidates drained per host. The drain is a safety net, not a
# second hunt; an impact-ranked cap keeps the best candidates and bounds cost.
DRAIN_CAP = 20

# ── S4: non-impact drain split ───────────────────────────────────────────────
# Feature flag; False (default) = single flat `cap` for every candidate,
# byte-identical to pre-S4 behavior. When True, the orchestrator caller gives
# `drain` an `is_impact_fn` + `nonimpact_cap` so non-impact-class residuals
# spend a lower, independent budget while impact-class residuals (the reason
# the drain exists) keep the full `cap`, untouched by non-impact exhaustion.
DRAIN_GATE = False
DRAIN_CAP_NONIMPACT = 5


def rank_candidates(cands: list[dict]) -> list[dict]:
    """Impact-first order, same key the surface ranker uses (lower impact_tier
    first, higher rank_boost within a tier) so the drain and the hunt agree on
    what 'most promising' means."""
    return rank_mod.rank_surface(cands or [])


def drain(candidates, *, confirmed, validate_fn, is_dupe_fn, rank_fn, cap,
          on_event=None, nonimpact_cap=None, is_impact_fn=None) -> dict:
    """Run `validate_fn` over the ranked, deduped candidates up to `cap`.

    validate_fn(cand) -> bool (True = promoted); is_dupe_fn(cand, confirmed) -> bool;
    rank_fn(list) -> list (ranked copy); on_event(name, **kw) optional telemetry.
    Fail-safe: a validate_fn (or is_impact_fn) that raises on one candidate never
    sinks the drain. Returns tallies {validated, promoted, skipped_dupe, capped}.

    S4 split (opt-in): when `is_impact_fn` is given, candidates it returns True
    for spend the full `cap` (unchanged); everything else spends a separate,
    independent `nonimpact_cap` budget (defaults to `cap` if not given, so a
    half-configured call never over-restricts). The two budgets never interact —
    an impact-class residual is never blocked by non-impact exhaustion, and
    exhausting the impact budget never caps a non-impact candidate early.
    Omitting `is_impact_fn` (today's call shape) keeps the single-cap behavior
    byte-identical to before S4."""
    res = {"validated": 0, "promoted": 0, "skipped_dupe": 0,
           "skipped_validated": 0, "capped": 0}
    try:
        ranked = rank_fn(list(candidates or []))
    except Exception:
        # a malformed candidate (e.g. impact_tier=None) must not sink the drain
        ranked = list(candidates or [])
    split = is_impact_fn is not None
    effective_nonimpact_cap = cap if nonimpact_cap is None else nonimpact_cap
    impact_used = 0
    nonimpact_used = 0
    for cand in ranked:
        if cand.get("_validated"):
            # already run through the gate (inline hunt-loop or an earlier drain) —
            # never re-spend a validate call on it, including across resumes
            res["skipped_validated"] += 1
            continue
        try:
            if is_dupe_fn(cand, confirmed):
                res["skipped_dupe"] += 1
                if on_event:
                    on_event("skip_dupe", cand=cand)
                continue
            if split and not is_impact_fn(cand):
                if nonimpact_used >= effective_nonimpact_cap:
                    res["capped"] += 1
                    continue
                nonimpact_used += 1
            else:
                if impact_used >= cap:
                    res["capped"] += 1
                    continue
                impact_used += 1
            res["validated"] += 1
            if validate_fn(cand):
                res["promoted"] += 1
                if on_event:
                    on_event("promoted", cand=cand)
        except Exception:
            # a single candidate's is_impact/dup/validate failure is attributable
            # noise, not a reason to abandon the rest of the drain
            if on_event:
                on_event("error", cand=cand)
    return res
