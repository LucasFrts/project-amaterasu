"""Scout program ranker: payout signal x under-scanned signal x Ledger
class down-weight.

Pure code, no network, no LLM — every external seam (HackerOne client,
RAG query function, Ledger records) is injected.
"""
from __future__ import annotations

from datetime import datetime, timezone

from amaterasu.ledger.store import rejections_for
from amaterasu.rag.mcp_server import search_core

# Starting-point normalization constants (left to the builder per the spec —
# not re-derived here, tune after real data).
_PAYOUT_UPPER_BOUND = 10_000.0  # a $10k+ avg_bounty_upper maxes payout_score
_RESOLVED_REPORTS_CEILING = 500.0
_PROGRAM_AGE_HORIZON_DAYS = 1825.0  # 5-year horizon
_CLASS_REJECTION_DOWNWEIGHT = 0.5  # never 0.0 — a rejection never fully excludes a class


def _clamp01(x: float) -> float:
    return max(0.0, min(1.0, x))


def _payout_score(stats: dict) -> float:
    upper = stats.get("avg_bounty_upper") or 0
    return _clamp01(upper / _PAYOUT_UPPER_BOUND)


def _days_since_launch(launched_at: str | None, *, now: datetime) -> float:
    if not launched_at:
        return _PROGRAM_AGE_HORIZON_DAYS
    try:
        launched = datetime.strptime(launched_at[:10], "%Y-%m-%d").replace(
            tzinfo=timezone.utc
        )
    except ValueError:
        return _PROGRAM_AGE_HORIZON_DAYS
    return max(0.0, (now - launched).total_seconds() / 86400.0)


def _under_scanned_score(program: str, stats: dict, *, rag_query_fn, now: datetime) -> float:
    hits = rag_query_fn(f"{program} disclosed report", k=8, source="bbd") or []
    rag_sub = 1.0 - _clamp01(len(hits) / 8.0)

    resolved = stats.get("resolved_reports") or 0
    resolved_sub = 1.0 - _clamp01(resolved / _RESOLVED_REPORTS_CEILING)

    days = _days_since_launch(stats.get("launched_at"), now=now)
    age_sub = 1.0 - _clamp01(days / _PROGRAM_AGE_HORIZON_DAYS)

    return (rag_sub + resolved_sub + age_sub) / 3.0


def score_program(
    program: str,
    *,
    client,
    rag_query_fn,
    ledger_records: list[dict],
    vuln_classes: tuple = (),
    now: datetime | None = None,
) -> dict:
    """Score a single HackerOne program.

    Returns {"program", "combined_score", "payout_score", "under_scanned_score",
    "error", "class_adjustments"}. Never raises — a program with no matching
    HackerOne team (stats has an "error" key) scores 0.0 across the board and
    reports that error instead of crashing the ranking run.
    """
    now = now or datetime.now(timezone.utc)
    stats = client.get_program_stats(program)
    if "error" in stats:
        return {
            "program": program,
            "combined_score": 0.0,
            "payout_score": 0.0,
            "under_scanned_score": 0.0,
            "error": stats["error"],
            "class_adjustments": {},
        }

    payout_score = _payout_score(stats)
    under_scanned_score = _under_scanned_score(program, stats, rag_query_fn=rag_query_fn, now=now)
    combined_score = (payout_score + under_scanned_score) / 2.0

    class_adjustments: dict[str, float] = {}
    for cls in vuln_classes:
        rejected = rejections_for(ledger_records, program=program, vuln_class=cls)
        class_adjustments[cls] = _CLASS_REJECTION_DOWNWEIGHT if rejected else 1.0

    return {
        "program": program,
        "combined_score": combined_score,
        "payout_score": payout_score,
        "under_scanned_score": under_scanned_score,
        "error": None,
        "class_adjustments": class_adjustments,
    }


def rank_programs(
    programs: list[str],
    *,
    client,
    ledger_records: list[dict],
    rag_query_fn=search_core,
    vuln_classes: tuple = (),
) -> list[dict]:
    """Score every program and sort by combined_score descending (stable sort
    keeps input order among ties, including among errored/0.0-score entries)."""
    scored = [
        score_program(
            p,
            client=client,
            rag_query_fn=rag_query_fn,
            ledger_records=ledger_records,
            vuln_classes=vuln_classes,
        )
        for p in programs
    ]
    return sorted(scored, key=lambda r: r["combined_score"], reverse=True)
