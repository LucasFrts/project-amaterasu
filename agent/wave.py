"""Parallel wave executor for the hunt loop. The hunt call (`run_hunt` ->
`provider.complete`) is a blocking, I/O-bound request, so a wave of distinct-class
leads runs concurrently on a thread pool. Results are returned ALIGNED TO INPUT
ORDER so the caller merges deterministically regardless of completion order. A worker
that raises yields `None` for its slot — one bad lead never aborts the wave.

width<=1 runs inline (identical to the sequential path — the byte-equivalence anchor).
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable


def run_wave(leads: list, hunt_one: Callable[[Any], Any], *,
             width: int) -> list[tuple[Any, Any]]:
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

    results: list[tuple[Any, Any] | None] = [None] * len(leads)

    def _call(i: int, lead: Any):
        try:
            return i, lead, hunt_one(lead)
        except Exception:
            return i, lead, None

    with ThreadPoolExecutor(max_workers=width) as ex:
        futs = [ex.submit(_call, i, lead) for i, lead in enumerate(leads)]
        for f in futs:
            i, lead, res = f.result()
            results[i] = (lead, res)
    return results  # type: ignore[return-value]
