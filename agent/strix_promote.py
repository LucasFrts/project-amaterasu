"""Promote strix findings to real candidates via a bounded native re-hunt.

Strix findings land as unread hypotheses (strix_integration.add_hypothesis) — a
deliberate dead end, because strix's self-report carries no request/response for
evidence.gate() to classify. This module turns the finding's endpoint back into a
native hunt lead and drives a BOUNDED re-hunt of it; only that native hunt's
evidence.gate() result can promote it to a candidate. Pure control flow: the
re-hunt and the candidate-count read are injected, so --mock and tests never spawn
a real hunt. See docs/superpowers/specs/2026-10-19-strix-promotion-path-design.md.
"""
from __future__ import annotations

from typing import Any, Callable

from amaterasu.agent.strix_integration import _SEVERITY_RANK


def _lead_key(lead: dict) -> str:
    """Match pivots.Worklist.key EXACTLY ("url|param|vuln_class", param "" when
    absent) so a strix lead dedups against sd.state["tested"] (string keys the
    native wave wrote). A tuple here silently never matches -> duplicate re-hunts."""
    return f"{lead.get('url') or ''}|{lead.get('param') or ''}|{lead.get('vuln_class') or ''}"


def promote_hunt_result(
    hres: dict,
    item: dict,
    *,
    sd,
    gate_fn: Callable[[dict], dict],
    validate_fn: Callable[[dict], bool] | None = None,
    normalize_fn: Callable[[str], str] | None = None,
    is_consult_fn: Callable[[dict], bool] | None = None,
) -> dict[str, int]:
    """Turn one native re-hunt result (`hres`) into a gated candidate on `sd`,
    reusing the REAL evidence gate + validator by injection (never the hunt loop's
    closure). Mirrors the core promote path of orchestrator._process_hunt_result
    (gate → add_candidate → validate), minus the loop-only bookkeeping (off-lead,
    probe-memory, verify lever, forced-consult). SAFETY: the candidate's evidence
    comes from the native hunt in `hres`, gated by `gate_fn` (the real
    evidence.gate) — a strix self-report is never added here. A hypothesis verdict
    stays a hypothesis. Returns {"candidates": n_added, "confirmed": n_validated}."""
    data = hres.get("data") if isinstance(hres, dict) else None
    cands = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
    out = {"candidates": 0, "confirmed": 0}
    for cand in cands:
        if not isinstance(cand, dict):
            continue
        if is_consult_fn is not None and is_consult_fn(cand):
            continue
        if normalize_fn is not None:
            cand["vuln_class"] = normalize_fn(cand.get("vuln_class") or "")
        g = gate_fn(cand)
        if g.get("verdict") == "hypothesis":
            sd.add_hypothesis(cand, g)
            continue
        cand["evidence_source"] = g.get("evidence_source")
        sd.add_candidate(cand)
        out["candidates"] += 1
        if validate_fn is not None and validate_fn(cand):
            out["confirmed"] += 1
    return out


def promote_strix_leads(
    leads: list[dict[str, Any]],
    *,
    already_hunted: set,
    cap: int,
    rehunt_fn: Callable[[dict], dict | None] | None,
    severity_rank: dict | None = None,
) -> dict[str, int]:
    """Re-hunt up to `cap` strix leads not already hunted this run, ranked by strix
    severity, and total the candidates/confirmed the re-hunt produced.

    - A lead whose (url, param, vuln_class) is in `already_hunted` is skipped — the
      native wave already covered it; strix's value is the NEW surface.
    - `rehunt_fn(lead) -> {"candidates": n, "confirmed": n}` drives ONE native
      re-hunt+promote and returns its precise counts (see promote_hunt_result).
      `None` => no-op seeding only (mock / tests / no-provider).
    Returns {"seeded": n, "rehunted": k, "candidates": c, "confirmed": c}."""
    rank = severity_rank or _SEVERITY_RANK
    counts = {"seeded": len(leads), "rehunted": 0, "candidates": 0, "confirmed": 0}
    if rehunt_fn is None:
        return counts
    fresh = [L for L in leads if _lead_key(L) not in already_hunted]
    fresh.sort(key=lambda L: rank.get(str(L.get("severity") or "").lower(), 99))
    for lead in fresh[:max(0, cap)]:
        r = rehunt_fn(lead) or {}
        counts["rehunted"] += 1
        counts["candidates"] += int(r.get("candidates", 0) or 0)
        counts["confirmed"] += int(r.get("confirmed", 0) or 0)
    return counts
