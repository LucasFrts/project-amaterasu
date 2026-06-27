"""Deterministic fingerprint -> known-CVE matcher over the B2 watchstack-cve
corpus. Pure code: no LLM, no network. (spec: 2026-06-27-cve-matcher-design.md)
"""
from __future__ import annotations

import re
from packaging.version import parse as _vparse, InvalidVersion

_OP_RE = re.compile(r"^\s*(<=|>=|==|=|<|>)?\s*(.+?)\s*$")


def _cmp(a: str, b: str) -> int:
    """-1/0/1 comparing version a vs b: PEP440 first, dotted-int fallback.

    Raises ValueError when neither side yields any digits (uncomparable).
    """
    try:
        pa, pb = _vparse(a), _vparse(b)
        return (pa > pb) - (pa < pb)
    except InvalidVersion:
        ta = tuple(int(x) for x in re.findall(r"\d+", a))
        tb = tuple(int(x) for x in re.findall(r"\d+", b))
        if not ta or not tb:
            raise ValueError("uncomparable versions")
        return (ta > tb) - (ta < tb)


def _satisfies_one(version: str, clause: str) -> bool:
    m = _OP_RE.match(clause)
    if not m:
        return False
    op, ver = m.group(1) or "==", m.group(2)
    try:
        c = _cmp(version, ver)
    except (ValueError, TypeError):
        return False
    return {"<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0,
            "==": c == 0, "=": c == 0}[op]


def _version_in_range(version: str, version_range: str) -> bool:
    """True iff `version` satisfies every comma-separated clause in
    `version_range` (e.g. '>=1.0,<2.0'). Bare version = exact match. Empty
    inputs or any parse failure -> False (never raises)."""
    if not version or not version_range:
        return False
    clauses = [c for c in version_range.split(",") if c.strip()]
    if not clauses:
        return False
    try:
        return all(_satisfies_one(version, c) for c in clauses)
    except Exception:
        return False
