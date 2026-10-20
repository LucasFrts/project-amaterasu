"""Technique KB — structured, machine-readable hunt knowledge keyed by
`(vuln_class, tech_signature)`.

Each entry carries injection-point patterns, mutation-expandable base payloads,
and a typed success *oracle* (how to recognize the exploit fired). Consumed BOTH
deterministically (`payload_forge` seed floor, hunt-prompt TECHNIQUE block,
tool recommend-set) AND by RAG. Generic only — never keyed to a target/challenge.

Design: NEVER raises into the pipeline. A malformed entry is skipped (logged via
an optional `elog`), a missing corpus yields `[]`, and every public function
degrades to its pre-KB behavior on an empty KB.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import yaml

from amaterasu.agent.tool_playbook import _fp_blob
from amaterasu.agent.vuln_catalog import _canonical_set, normalize_vuln_class

# The closed success-oracle taxonomy (the generic "recognize victory" layer).
ORACLE_TYPES = frozenset({
    "body-reflection", "dom-render", "status-delta", "auth-state-change",
    "timing-blind", "oob-interaction", "error-leak", "data-exfil-match",
    "content-diff",
})

# KB oracle type -> payload_forge._ORACLE_TYPES ({reflect,timing,callback,error,diff}).
# Anything not explicitly mapped collapses to the weakest forge oracle ("diff").
_SHIM = {
    "body-reflection": "reflect",
    "timing-blind": "timing",
    "oob-interaction": "callback",
    "error-leak": "error",
}

_DEFAULT_ROOT = Path(__file__).resolve().parent.parent / "knowledge-base" / "technique-kb"


def shim_oracle_type(kb_type: str) -> str:
    """Map a KB oracle type onto forge's accepted oracle vocabulary."""
    return _SHIM.get(str(kb_type or "").strip().lower(), "diff")


def _valid_entry(e: object) -> bool:
    if not isinstance(e, dict):
        return False
    vc = normalize_vuln_class(str(e.get("vuln_class") or ""))
    if vc not in _canonical_set():
        return False
    oracle = e.get("oracle")
    if not isinstance(oracle, dict) or str(oracle.get("type", "")).strip() not in ORACLE_TYPES:
        return False
    payloads = e.get("payloads")
    if not isinstance(payloads, list) or not payloads:
        return False
    if not all(isinstance(p, str) and p.strip() for p in payloads):
        return False
    return True


def _load_root(root: Path, *, elog=None) -> list[dict]:
    out: list[dict] = []
    if not root.is_dir():
        return out
    for path in sorted(root.glob("**/*.yml")):
        try:
            doc = yaml.safe_load(path.read_text())
        except Exception:
            if elog is not None:
                elog.subsystem("technique_kb_malformed", path=str(path), reason="yaml")
            continue
        if _valid_entry(doc):
            out.append(doc)
        elif elog is not None:
            elog.subsystem("technique_kb_malformed", path=str(path), reason="schema")
    return out


@lru_cache(maxsize=4)
def _load_cached(root_str: str) -> tuple[dict, ...]:
    return tuple(_load_root(Path(root_str)))


def load(root: Path | None = None, *, elog=None) -> list[dict]:
    """All schema-valid KB entries under `root` (default: the committed corpus).
    Invalid entries are skipped. Never raises."""
    if root is not None or elog is not None:
        return _load_root(Path(root) if root is not None else _DEFAULT_ROOT, elog=elog)
    return [dict(e) for e in _load_cached(str(_DEFAULT_ROOT))]
