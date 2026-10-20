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


def _lead_key(lead: dict) -> tuple:
    return (lead.get("url"), lead.get("param"), lead.get("vuln_class"))


def promote_strix_leads(
    leads: list[dict[str, Any]],
    *,
    already_hunted: set,
    cap: int,
    rehunt_fn: Callable[[dict], None] | None,
    candidates_before_fn: Callable[[], int],
    severity_rank: dict | None = None,
) -> dict[str, int]:
    """Re-hunt up to `cap` strix leads not already hunted this run, ranked by strix
    severity, and count how many new candidates the re-hunt produced.

    - A lead whose (url, param, vuln_class) is in `already_hunted` is skipped — the
      native wave already covered it; strix's value is the NEW surface.
    - `rehunt_fn(lead)` drives one native re-hunt+merge (candidates land as a side
      effect, same as the main wave). `None` => no-op (mock/tests/no-provider).
    - `candidates_before_fn()` reads the current candidate count so new candidates
      are attributed to the re-hunt, never to strix's own report.
    Returns {"seeded": n, "rehunted": k, "candidates": c}."""
    rank = severity_rank or _SEVERITY_RANK
    counts = {"seeded": len(leads), "rehunted": 0, "candidates": 0}
    if rehunt_fn is None:
        return counts
    fresh = [L for L in leads if _lead_key(L) not in already_hunted]
    fresh.sort(key=lambda L: rank.get(str(L.get("severity") or "").lower(), 99))
    for lead in fresh[:max(0, cap)]:
        before = candidates_before_fn()
        rehunt_fn(lead)
        after = candidates_before_fn()
        counts["rehunted"] += 1
        counts["candidates"] += max(0, after - before)
    return counts
