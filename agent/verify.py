"""Lever 2 — adversarial candidate verification (advises only).

For each candidate finding, run one short adversarial re-test (`verify_fn`) and
annotate the candidate with the verdict. This NEVER promotes: the existing 7-Q /
finding gate still owns the promote decision and reads `cand["verify"]` as extra
evidence. Deterministic orchestration; `verify_fn` is injected (an LLM verifier
agent in prod, a fake in tests). A crashing verify degrades to no annotation —
it never aborts the batch.

See docs/superpowers/specs/2026-10-18-agentic-swarm-evolution-design.md §8.
"""
from __future__ import annotations

from typing import Callable


def verify_candidates(cands: list[dict], *, verify_fn: Callable[[dict], dict],
                      max_n: int | None = None) -> list[dict]:
    """Annotate up to `max_n` candidates (default all) with their verify verdict.

    Mutates nothing about promotion — only sets `cand["verify"] = verdict`.
    Returns the (same, annotated) candidate list.
    """
    limit = len(cands) if max_n is None else max(0, min(max_n, len(cands)))
    for i, cand in enumerate(cands):
        if i >= limit:
            break
        try:
            verdict = verify_fn(cand)
        except Exception:
            continue  # a crashing verify never aborts the batch
        if isinstance(verdict, dict):
            cand["verify"] = verdict
    return cands
