"""Parallel wave executor for the hunt loop. The hunt call (`run_hunt` ->
`provider.complete`) is a blocking, I/O-bound request, so a wave of distinct-class
leads runs concurrently on a thread pool. Results are returned ALIGNED TO INPUT
ORDER so the caller merges deterministically regardless of completion order. A worker
that raises yields `None` for its slot — one bad lead never aborts the wave.

width<=1 runs inline (identical to the sequential path — the byte-equivalence anchor).
"""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeout
from typing import Any, Callable


def run_wave(leads: list, hunt_one: Callable[[Any], Any], *,
             width: int, wall: float | None = None) -> list[tuple[Any, Any]]:
    """Run `hunt_one` over `leads`, results aligned to input order. `wall` (seconds)
    caps the TOTAL wave wait: a lead still running at the deadline yields None
    (skipped, like any failed lead) and its worker is abandoned, so one stuck/slow
    hunt never freezes the loop. Every hunt primitive is independently bounded
    (API/MCP/subprocess), so an abandoned worker terminates on its own shortly after."""
    if not leads:
        return []
    if width <= 1 or len(leads) == 1:
        out: list[tuple[Any, Any]] = []
        for lead in leads:
            try:
                out.append((lead, hunt_one(lead)))
            except Exception:
                out.append((lead, None))
        return out

    results: list[tuple[Any, Any] | None] = [(lead, None) for lead in leads]

    def _call(i: int, lead: Any):
        try:
            return i, lead, hunt_one(lead)
        except Exception:
            return i, lead, None

    deadline = (time.monotonic() + wall) if wall else None
    ex = ThreadPoolExecutor(max_workers=width)
    try:
        futs = [ex.submit(_call, i, lead) for i, lead in enumerate(leads)]
        for f in futs:
            remaining = None if deadline is None else max(0.0, deadline - time.monotonic())
            try:
                i, lead, res = f.result(timeout=remaining)
                results[i] = (lead, res)
            except FuturesTimeout:
                pass                       # lead overran the wall — stays (lead, None)
    finally:
        ex.shutdown(wait=False, cancel_futures=True)
    return results  # type: ignore[return-value]
