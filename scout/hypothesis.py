"""Validated LLM output contract for the Hypothesis layer (G3).

Both Hypothesis roles (broad, specific — see `roles.py`) ask an LLM for a
fenced ```json``` block matching a fixed schema. This module is the one place
that reply is parsed and validated into code: a malformed/unparseable/
partially-shaped reply is never an error — it degrades to zero `Hypothesis`
entries for that role, same posture as `agent.dispatch.extract_json()`
returning `None`.
"""
from __future__ import annotations

from dataclasses import dataclass

from amaterasu.agent import vuln_catalog
from amaterasu.agent.dispatch import extract_json


@dataclass
class Hypothesis:
    vuln_class: str
    target_hint: str
    rationale: str
    confidence: float
    source: str


def parse_hypothesis_reply(
    raw: str, *, source: str, elog=None, caller: str = "hypothesis"
) -> list[Hypothesis]:
    """Parse an LLM reply into a list of `Hypothesis`. Never raises: any
    parse failure, non-list shape, or per-entry field gap degrades to an
    empty list (or that entry simply being skipped), never an exception."""
    parsed = extract_json(raw)
    if not isinstance(parsed, list):
        return []

    out: list[Hypothesis] = []
    for entry in parsed:
        if not isinstance(entry, dict):
            continue
        if not all(k in entry for k in ("vuln_class", "target_hint", "rationale")):
            continue
        try:
            confidence = float(entry.get("confidence", 0.0))
        except (TypeError, ValueError):
            confidence = 0.0
        confidence = max(0.0, min(1.0, confidence))
        vuln_class = vuln_catalog.normalize_vuln_class(
            entry["vuln_class"], elog=elog, caller=caller
        )
        out.append(
            Hypothesis(
                vuln_class=vuln_class,
                target_hint=entry["target_hint"],
                rationale=entry["rationale"],
                confidence=confidence,
                source=source,
            )
        )
    return out
