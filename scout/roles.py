"""Hypothesis roles: the only two LLM judgment calls in the Scout layer.

Both roles are a pure prompt+parse seam — `context` (scope text, prior-apex
summary, Ledger history, ...) is assembled by the caller (the `hypothesize`
CLI command), not fetched here. Neither role raises: a dead/erroring
`provider.complete` or a malformed reply both degrade to an empty list,
mirroring `parse_hypothesis_reply`'s own fail-safe contract — a broken
Hypothesis role must never crash the `hypothesize` CLI.
"""
from __future__ import annotations

from amaterasu.scout.hypothesis import Hypothesis, parse_hypothesis_reply

_BROAD_MODEL = "claude-sonnet-4-6"
_SPECIFIC_MODEL = "claude-sonnet-4-6"


def _prompt_broad(program: str, context: dict) -> str:
    return (
        f"You are scouting the HackerOne program '{program}' for under-tested "
        "scope before a hunt starts. Given the context below (scope text, prior "
        "apex summaries, Ledger history — may be empty), propose 2-3 broad "
        "theses about which scope/asset areas are most likely under-tested.\n\n"
        f"Context:\n{context}\n\n"
        'Reply with ONLY a fenced ```json``` block containing a JSON array of '
        'objects, each shaped as: {"vuln_class": str, "target_hint": str, '
        '"rationale": str, "confidence": float between 0 and 1}.'
    )


def _prompt_specific(program: str, context: dict) -> str:
    return (
        f"You are scouting the HackerOne program '{program}' for likely bug "
        "classes based on its stack/fingerprint. Given the context below "
        "(scope text, fingerprint data, prior findings — may be empty), "
        "propose 2-3 specific vuln-class guesses driven by that stack.\n\n"
        f"Context:\n{context}\n\n"
        'Reply with ONLY a fenced ```json``` block containing a JSON array of '
        'objects, each shaped as: {"vuln_class": str, "target_hint": str, '
        '"rationale": str, "confidence": float between 0 and 1}.'
    )


def broad_hypothesis(program: str, *, provider, context: dict) -> list[Hypothesis]:
    try:
        reply = provider.complete(_prompt_broad(program, context), model=_BROAD_MODEL)
    except Exception:
        return []
    return parse_hypothesis_reply(reply, source="broad")


def specific_hypothesis(program: str, *, provider, context: dict) -> list[Hypothesis]:
    try:
        reply = provider.complete(_prompt_specific(program, context), model=_SPECIFIC_MODEL)
    except Exception:
        return []
    return parse_hypothesis_reply(reply, source="specific")
