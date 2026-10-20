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


def rank_candidates(cands: list[dict]) -> list[dict]:
    """Impact-first order, same key the surface ranker uses (lower impact_tier
    first, higher rank_boost within a tier) so the drain and the hunt agree on
    what 'most promising' means."""
    return rank_mod.rank_surface(cands or [])


def drain(candidates, *, confirmed, validate_fn, is_dupe_fn, rank_fn, cap,
          on_event=None) -> dict:
    """Run `validate_fn` over the ranked, deduped candidates up to `cap`.

    validate_fn(cand) -> bool (True = promoted); is_dupe_fn(cand, confirmed) -> bool;
    rank_fn(list) -> list (ranked copy); on_event(name, **kw) optional telemetry.
    Fail-safe: a validate_fn that raises on one candidate never sinks the drain.
    Returns tallies {validated, promoted, skipped_dupe, capped}."""
    res = {"validated": 0, "promoted": 0, "skipped_dupe": 0,
           "skipped_validated": 0, "capped": 0}
    try:
        ranked = rank_fn(list(candidates or []))
    except Exception:
        # a malformed candidate (e.g. impact_tier=None) must not sink the drain
        ranked = list(candidates or [])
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
            if res["validated"] >= cap:
                res["capped"] += 1
                continue
            res["validated"] += 1
            if validate_fn(cand):
                res["promoted"] += 1
                if on_event:
                    on_event("promoted", cand=cand)
        except Exception:
            # a single candidate's dup/validate failure is attributable noise, not a
            # reason to abandon the rest of the drain
            if on_event:
                on_event("error", cand=cand)
    return res
