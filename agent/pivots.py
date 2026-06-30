"""Dynamic hunt worklist: a priority queue of leads the orchestrator pops best-first,
plus pivot extraction that turns probe observations into new leads. Deterministic —
the LLM may *propose* pivots, but every lead is scope-gated, deduped and depth-capped
here before it can be hunted."""
from __future__ import annotations

import heapq
from dataclasses import dataclass, field
from typing import Callable

from amaterasu.agent import config


@dataclass(order=True)
class Lead:
    priority: float
    url: str = field(compare=False)
    host: str = field(compare=False)
    param: str = field(default="", compare=False)
    vuln_class: str = field(default="", compare=False)
    seed: dict | None = field(default=None, compare=False)
    case: str = field(default="ranked", compare=False)
    depth: int = field(default=0, compare=False)


def make_lead(*, url: str, host: str, param: str = "", vuln_class: str = "",
              seed: dict | None = None, case: str = "ranked", depth: int = 0,
              signal: bool = False) -> Lead:
    """Build a Lead with its priority precomputed. Lower `priority` pops first
    (heapq is a min-heap), so we negate the score: impact weight + seed confidence
    + a small bonus when the spawning probe showed a positive signal."""
    conf = float((seed or {}).get("confidence", 0) or 0)
    score = config.impact_weight(vuln_class) + conf + (0.25 if signal else 0.0)
    return Lead(priority=-score, url=url, host=host, param=param,
                vuln_class=vuln_class, seed=seed, case=case, depth=depth)


class Worklist:
    """Min-heap of Leads. `push` is the only enqueue path and enforces depth cap,
    scope and dedup (vs already-tested and already-queued keys)."""

    def __init__(self, seeds: list[Lead], *, is_tested: Callable[[str], bool],
                 in_scope: Callable[[str], bool]):
        self._is_tested = is_tested
        self._in_scope = in_scope
        self._queued: set[str] = set()
        self._heap: list[Lead] = []
        for lead in seeds:
            self.push(lead)

    def key(self, lead: Lead) -> str:
        return f"{lead.url}|{lead.param}|{lead.vuln_class}"

    def push(self, lead: Lead) -> bool:
        if lead is None or not lead.url or not lead.host:
            return False
        if lead.depth > config.PIVOT_DEPTH_CAP:
            return False
        if not self._in_scope(lead.host):
            return False
        k = self.key(lead)
        if k in self._queued or self._is_tested(k):
            return False
        self._queued.add(k)
        heapq.heappush(self._heap, lead)
        return True

    def pop(self) -> Lead | None:
        if not self._heap:
            return None
        return heapq.heappop(self._heap)

    def __len__(self) -> int:
        return len(self._heap)
