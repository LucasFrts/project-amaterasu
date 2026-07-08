"""SP3 §4.3 deterministic replay diff: score owner-baseline / cross / unauth
responses into IDOR/BAC verdicts. Pure + offline — no LLM, no network."""
from __future__ import annotations

import json as _json
import re
from urllib.parse import parse_qs, urlparse

from amaterasu.agent.config import BODY_SIM_THRESHOLD, DENY_STATUS

_TOKEN = re.compile(r"[A-Za-z0-9_]+")


def _canon(s: str) -> str:
    """JSON-canonicalize (sorted keys) so body_similarity ignores key order;
    non-JSON passes through unchanged."""
    try:
        return _json.dumps(_json.loads(s), sort_keys=True)
    except Exception:
        return s or ""


def _tokens(text: str) -> set:
    return set(_TOKEN.findall(text or ""))


def body_similarity(a: str, b: str) -> float:
    """Jaccard token similarity 0..1 over JSON-canonicalized bodies."""
    ta, tb = _tokens(_canon(a)), _tokens(_canon(b))
    if not ta and not tb:
        return 1.0
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


def _idish(seg: str) -> bool:
    return seg.isdigit() or (len(seg) >= 8 and seg.replace("-", "").isalnum())


def owner_tokens(instance: dict) -> set:
    """Concrete owner-identifying values from the captured request: real id path
    segments (the ones that templated to :id) + query ref VALUES. Used to prove a
    cross/unauth response actually leaked THIS owner's object (not a generic page)."""
    parsed = urlparse(str(instance.get("url", "") or ""))
    toks: set = set()
    for seg in (parsed.path or "").split("/"):
        if seg and _idish(seg):
            toks.add(seg)
    for vals in parse_qs(parsed.query).values():
        for v in vals:
            if v:
                toks.add(v)
    return {t for t in toks if len(t) >= 2}
