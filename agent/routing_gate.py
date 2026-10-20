"""Deterministic routing enforcement — class -> specialist skill, fail-closed.

Resolves a vuln-class to the specialist skill that must handle it. A class with
a specialist skill is dispatched dedicated with that skill; a class with none is
reported `specialist=False` so the orchestrator can emit an explicit
`no_specialist` signal and fall to the generic pentester VISIBLY — never a silent
downgrade. Single source of truth for "does a specialist exist" is
`personas.skill_dir_for` (no duplicated class->skill table).

Deterministic, no LLM, no I/O. See
docs/superpowers/specs/2026-10-18-agentic-swarm-evolution-design.md §7.
"""
from __future__ import annotations

from dataclasses import dataclass


# Classes whose COGNITIVE JOB + TOOLCHAIN differ enough to warrant a distinct
# persona (not just a different skill). Everything else = the generic "hunt"
# pentester with its class skill injected. Kept deliberately small (§4: persona
# axis is expensive; specialization lives in the skill axis).
_CLASS_PERSONA = {
    "business-logic": "logic_hunt",   # browser-flow toolchain
}


@dataclass(frozen=True)
class Route:
    persona: str
    skill: str | None
    specialist: bool
    vuln_class: str


def resolve(vuln_class: str | None) -> Route:
    """Map a vuln-class to its specialist route. Fail-closed on unknown/empty."""
    from amaterasu.agent import personas

    raw = (vuln_class or "").strip()
    # coerce the (often editorialized) class so the canonical label + persona
    # match the same token skill_dir_for resolves the specialist from.
    norm = personas.coerce_vuln_class(raw.lower()) if raw else ""
    skill = personas.skill_dir_for(raw) if raw else None
    persona = _CLASS_PERSONA.get(norm, "hunt")
    return Route(persona=persona, skill=skill, specialist=skill is not None, vuln_class=norm)
