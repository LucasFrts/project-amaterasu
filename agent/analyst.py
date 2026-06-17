"""Deterministic RAG step: turn a tech/vuln query into blackboard intel (no LLM)."""
from __future__ import annotations


def analyze(query_text: str, *, query_fn, k: int = 5) -> list[dict]:
    """query_fn(text) -> list[Hit-like]. Returns intel dicts for the blackboard."""
    intel = []
    for h in query_fn(query_text)[:k]:
        intel.append({
            "target": query_text,
            "ref": getattr(h, "ref", ""),
            "source": getattr(h, "source", ""),
            "impact_tier": getattr(h, "impact_tier", 3),
            "vuln_class": getattr(h, "vuln_class", []),
            "note": (getattr(h, "snippet", "") or "")[:200],
        })
    return intel
