"""Write-up-assisted fallback (skeleton).

When autonomous hunting fails repeatedly on one lead, feed a class-matched
methodology write-up from the arsenal RAG into the next hunt body instead of
giving up. This module is the pure, testable core: a per-lead consecutive-
failure tally and a cap-bounded METHODOLOGY-block builder. It is NOT yet wired
into the hunt loop (`_hunt_one_lead`) — that wiring, and the real
`rag_search(source="arsenal")` pull, land in a follow-up plan once the swarm's
arsenal RAG source is on main. Until then `build_methodology_block` degrades to
a no-op, so nothing breaks by importing/using it early.
"""
from __future__ import annotations

from amaterasu.agent.config import WRITEUP_FALLBACK_CAP, TOOL_OBS_CAP_BYTES

_HEADER = "METHODOLOGY (from a confirmed write-up): "


class LeadFailureTally:
    """Counts CONSECUTIVE failed laps per lead key. A non-failed lap (a candidate
    or any progress) resets that lead's streak. `should_inject` fires once the
    streak reaches the cap. Lead-scoped — distinct from the run-wide
    NO_PROGRESS spin guard, which resets on any activity run-wide."""

    def __init__(self, cap: int = WRITEUP_FALLBACK_CAP):
        self._cap = cap
        self._counts: dict[str, int] = {}

    def record(self, lead_key: str, *, failed: bool) -> None:
        if failed:
            self._counts[lead_key] = self._counts.get(lead_key, 0) + 1
        else:
            self._counts[lead_key] = 0

    def failures(self, lead_key: str) -> int:
        return self._counts.get(lead_key, 0)

    def should_inject(self, lead_key: str) -> bool:
        return self._counts.get(lead_key, 0) >= self._cap


def build_methodology_block(vuln_class: str, *, rag_fn=None,
                            cap: int = TOOL_OBS_CAP_BYTES) -> str:
    """Pull a class-matched write-up from the arsenal RAG and format it as a
    METHODOLOGY block for the hunt body's `briefing` seam, truncated to `cap`
    bytes. Returns "" when `rag_fn` is absent, yields nothing, or raises — a
    no-op degrade so this ships before the arsenal RAG source is wired.

    `rag_fn(query, *, source, k) -> list[dict]` matches rag_search's shape; each
    hit is expected to carry a `"text"` field.
    """
    if rag_fn is None:
        return ""
    try:
        hits = rag_fn(f"methodology to exploit {vuln_class}", source="arsenal", k=3)
    except Exception:
        return ""
    texts = [str((h or {}).get("text") or "").strip() for h in (hits or [])]
    texts = [t for t in texts if t]
    if not texts:
        return ""
    block = _HEADER + " ".join(texts)
    encoded = block.encode()
    if len(encoded) <= cap:
        return block
    # Truncate on the byte boundary and drop any partial trailing char.
    return encoded[:cap].decode(errors="ignore")
