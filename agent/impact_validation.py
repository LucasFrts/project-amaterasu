"""Slice 4: deterministic impact-bet validation.

Give the autonomous validate phase a deterministic own/cross/unauth authorization
replay for authz-class candidates. The theory PROPOSES impact (impact_bet); this
module CONFIRMS access via replay + diff.classify; the 7-Q LLM gate still OWNS the
final promote. Fully deterministic, fail-safe (never raises), egress-only transport.
"""
from __future__ import annotations

from amaterasu.agent import replay as replay_mod, diff as diff_mod

_AUTHZ_CLASSES = {
    "idor", "bac", "broken-access-control", "access-control",
    "broken-object-level-authorization", "bola", "privilege-escalation",
}


def _is_authz(vuln_class) -> bool:
    return str(vuln_class or "").strip().lower() in _AUTHZ_CLASSES


def _build_instance(cand: dict, *, seed_url: str = "") -> dict | None:
    url = str(cand.get("url") or cand.get("endpoint") or seed_url or "").strip()
    if not url:
        return None
    return {
        "method": str(cand.get("method", "GET")).upper(),
        "url": url,
        "headers": {},
        "body": cand.get("body"),
    }


def _resolve_identities(cand: dict, identities: list) -> tuple:
    ids = [c for c in (identities or []) if isinstance(c, dict)]
    if not ids:
        return None, None
    prefer = str(cand.get("identity") or cand.get("as_identity") or "").strip()
    owner = next((c for c in ids if str(c.get("name", "")) == prefer), None) if prefer else None
    if owner is None:
        owner = ids[0]
    other = next((c for c in ids if c is not owner), None)
    return owner, other


def impact_check(cand: dict, *, theory, identities, scope_gate, send_fn) -> dict | None:
    """Deterministic authz replay for an authz-class candidate. Returns a compact
    verdict dict when the check RAN (verdicts may be []), or None to fall back to
    the pure-LLM validate. Never raises."""
    try:
        if not _is_authz(cand.get("vuln_class")):
            return None
        owner, other = _resolve_identities(cand, identities)
        if owner is None:
            return None
        instance = _build_instance(cand, seed_url=str(cand.get("seed_url", "")))
        if instance is None:
            return None
        return _run(cand, instance, owner, other, theory, scope_gate, send_fn)
    except Exception:
        return None


def _run(cand, instance, owner, other, theory, scope_gate, send_fn) -> dict | None:
    matrix = replay_mod.replay_matrix(
        instance, owner_identity=owner, other_identity=other,
        scope_gate=scope_gate, send_fn=send_fn, confirm=False)
    own = matrix.get("own")
    if not isinstance(own, dict) or own.get("refused") or "body" not in own:
        # No authorized baseline was ever established (non-idempotent method
        # refused, out-of-scope owner URL, or egress down) -> we could NOT test,
        # not "tested and found nothing". Fall back to pure-LLM validate rather
        # than injecting a misleading empty-diff reject signal.
        return None
    refused = None
    for slot in ("own", "cross", "unauth"):
        rec = matrix.get(slot)
        if isinstance(rec, dict) and rec.get("refused"):
            refused = str(rec.get("refused"))
            break
    verdicts = diff_mod.classify(
        instance=instance, baseline_body=str(own.get("body", "")),
        cross=matrix.get("cross"), unauth=matrix.get("unauth"))
    bet_claim = ""
    if theory is not None:
        try:
            bet_claim = str((theory.impact_bet or {}).get("claim", ""))
        except Exception:
            bet_claim = ""
    return {
        "ran": True,
        "verdicts": verdicts,
        "top": verdicts[0] if verdicts else None,
        "identities_used": {"owner": (owner or {}).get("name"),
                            "other": (other or {}).get("name")},
        "bet_claim": bet_claim,
        "refused": refused,
    }
