"""Three-state hunt verdict + deterministic proof verification.

A hunt reply is normalized to exactly one of confirmed / killed / continue.
`proof_check` verifies an impact-class candidate's declared proof marker against
the response the agent attached — a pure function, no Burp connection (the
orchestrator has no Python Burp client; the agent already captured the response
via mcp__burp__send_http1_request)."""
from __future__ import annotations

import re
from typing import Optional

_STATUSES = {"confirmed", "killed", "continue"}


def parse_verdict(data) -> Optional[dict]:
    """Normalize an agent reply to a verdict dict, or None if it is not a verdict
    (e.g. a legacy candidate list) so the caller can fall back to legacy handling."""
    if isinstance(data, dict) and data.get("status") in _STATUSES:
        return data
    return None


def _marker_tokens(proof_note: str) -> list[str]:
    """Extract the concrete strings a proof claims to observe: quoted spans,
    reflected tokens, status codes, or the longest alnum run as a last resort."""
    if not proof_note:
        return []
    quoted = re.findall(r"[`'\"]([^`'\"]{3,})[`'\"]", proof_note)
    if quoted:
        return [q.strip() for q in quoted if q.strip()]
    # fall back to distinctive alnum tokens >= 3 chars (e.g. an injected marker)
    toks = re.findall(r"[A-Za-z0-9_:/.-]{3,}", proof_note)
    return toks[-3:] if toks else []


def proof_check(cand: dict) -> Optional[bool]:
    """True: a claimed marker is present in the attached response.
    False: response present but no claimed marker found (provably absent).
    None: cannot determine (no response, or no extractable marker)."""
    response = str(cand.get("response", "")).strip()
    if not response:
        return None
    markers = _marker_tokens(str(cand.get("proof_note", "")))
    if not markers:
        return None
    return any(m in response for m in markers)
