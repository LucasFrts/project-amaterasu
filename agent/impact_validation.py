"""Slice 4: deterministic impact-bet validation.

Give the autonomous validate phase a deterministic own/cross/unauth authorization
replay for authz-class candidates. The theory PROPOSES impact (impact_bet); this
module CONFIRMS access via replay + diff.classify; the 7-Q LLM gate still OWNS the
final promote. Fully deterministic, fail-safe (never raises), egress-only transport.
"""
from __future__ import annotations

from amaterasu.agent import replay as replay_mod, diff as diff_mod

# Exact canonical tokens (cheap path) …
_AUTHZ_CLASSES = {
    "idor", "bac", "broken-access-control", "access-control",
    "broken-object-level-authorization", "bola", "privilege-escalation",
    "account-takeover", "ato", "auth-bypass",
}
# … and the phrases a hunter actually writes. An exact-set match graded this
# module DEAD on two measured runs: real labels are free text ("IDOR on
# /api/basket/{id}", "sql injection (authentication bypass)"), never the canonical
# token. Substrings are specific enough that no injection/XSS label matches — the
# false-positive cost is real replay traffic, so keep them phrases, not words.
_AUTHZ_PHRASES = (
    "idor", "bola", "access control", "access-control",
    "privilege escalation", "privilege-escalation", "privesc",
    "account takeover", "account-takeover",
    "auth bypass", "auth-bypass",
    "authentication bypass", "authorization bypass",
)


def _is_authz(vuln_class) -> bool:
    """True when the candidate's impact is an AUTHORIZATION claim — which is what
    the own/cross/unauth replay can actually prove. A SQLi that yields an
    authentication bypass qualifies: the unauth replay IS the impact evidence."""
    from amaterasu.agent.vuln_catalog import normalize_vuln_class
    t = normalize_vuln_class(str(vuln_class or "").strip().lower())
    if t in _AUTHZ_CLASSES:
        return True
    return any(p in t for p in _AUTHZ_PHRASES)


def skip_reason(cand: dict, *, identities, send_fn) -> str | None:
    """Why impact_check will not run for this candidate, or None if it will.

    Exists so a skip is ATTRIBUTABLE: silence here previously read the same
    whether no authz candidate ever arrived or the matcher was broken, which is
    exactly how this module stayed dead across releases."""
    if send_fn is None:
        return "no_transport"
    if not [c for c in (identities or []) if isinstance(c, dict)]:
        return "no_identities"
    if not _is_authz(cand.get("vuln_class")):
        return "not_authz"
    if not str(cand.get("url") or cand.get("endpoint") or cand.get("seed_url") or "").strip():
        return "no_url"
    return None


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
    if prefer:
        # Item 8: normalize an abbreviated/misspelled label (userA) to the canonical
        # registered identity name (eval-user-a) so the owner binds to the intended
        # account instead of silently falling through to ids[0].
        from amaterasu.agent import session as session_mod
        canon = session_mod.canonical_identity(
            prefer, [str(c.get("name", "")) for c in ids])
        if canon:
            prefer = canon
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


# --- forged-credential privilege-escalation differential --------------------
# Additive, self-contained path for a FORGED-token / spoofed-identity escalation
# (JWT alg:none or weak-HS256, re-signed via battery/jwt_forge). It does NOT
# reuse diff.classify: that oracle proves IDOR/BAC (an UNAUTHORIZED replay sees
# the OWNER's data), the OPPOSITE direction. Here the claim is "a forged
# credential UNLOCKS privileged access the base credential cannot reach", so the
# verdict is a direct forged-vs-base response differential.


def _fv_status(resp) -> int:
    try:
        return int((resp or {}).get("status") or 0)
    except (TypeError, ValueError):
        return 0


def _fv_body(resp) -> str:
    return str((resp or {}).get("body", "") or "")


def _forge_verdict(instance: dict, forged: dict, base: dict,
                   unauth: dict | None = None) -> dict:
    """Confirm a forge ONLY on the unlocked-privilege differential. Deterministic.

    strong  iff the forged response is AUTHORIZED (2xx with a body) AND the base
            identity does NOT reach the same authorized response -- i.e. base is
            denied (4xx) OR gets a materially different (lesser) body.
    none    when the forged side is not authorized (forge bought nothing), when
            the base response was never established (we could not test the
            differential), or when the base reaches the SAME authorized response
            (the server IGNORED the forged credential -> not a forge). "Forged
            token accepted / 200" alone is NEVER a confirm.
    """
    from amaterasu.agent import diff as diff_mod
    from amaterasu.agent.config import BODY_SIM_THRESHOLD, DENY_STATUS

    fs, fb = _fv_status(forged), _fv_body(forged)
    bs, bb = _fv_status(base), _fv_body(base)
    ev = {"vuln_class": "jwt-forgery", "forged_status": fs, "base_status": bs}

    if not (200 <= fs < 300) or not fb:
        return {**ev, "confidence": "none",
                "why": f"forged credential did not unlock access (status {fs})"}
    # The base contrast MUST have been genuinely established; a refused/empty
    # base means we could NOT test the differential -> never a false strong.
    if not isinstance(base, dict) or base.get("refused") or "body" not in base:
        return {**ev, "confidence": "none",
                "why": "base response not established; differential untestable"}

    sim = diff_mod.body_similarity(fb, bb)
    ev["base_forged_body_sim"] = round(sim, 3)
    if (200 <= bs < 300) and sim >= BODY_SIM_THRESHOLD:
        # base reaches the same authorized response: the forged claims were
        # ignored, or the base is already privileged -> not a forge.
        return {**ev, "confidence": "none",
                "why": "base credential reaches the same response; forge not honored"}

    base_denied = bs in DENY_STATUS or bs >= 400
    materially_lesser = sim < BODY_SIM_THRESHOLD
    if base_denied or materially_lesser:
        ua = _fv_status(unauth) if unauth else None
        return {**ev, "confidence": "strong", "unauth_status": ua,
                "why": (f"forged credential unlocked privileged access (status {fs}) "
                        f"the base credential (status {bs}, body sim {sim:.2f}) "
                        f"cannot reach")}
    return {**ev, "confidence": "none",
            "why": "no privilege differential between forged and base credential"}


def forge_differential(cand: dict, *, base_identity, forged_identity,
                       scope_gate, send_fn) -> dict | None:
    """Differential confirmation for a forged-credential privilege escalation.

    Replays the SAME request as the forged identity, the base identity, and
    unauth, then applies `_forge_verdict`. Returns a verdict dict when the check
    RAN (verdict may be `confidence=none`), or None when it could not run (no
    forged identity, un-buildable instance, or the forged replay was refused /
    established no baseline). Never raises; egress-only transport."""
    try:
        if forged_identity is None:
            return None
        instance = _build_instance(cand, seed_url=str(cand.get("seed_url", "")))
        if instance is None:
            return None
        forged = replay_mod.replay(instance, identity=forged_identity,
                                   scope_gate=scope_gate, send_fn=send_fn, confirm=False)
        if not isinstance(forged, dict) or forged.get("refused") or "body" not in forged:
            # forged replay out-of-scope / refused / no response -> fall back
            return None
        base = replay_mod.replay(instance, identity=base_identity,
                                 scope_gate=scope_gate, send_fn=send_fn, confirm=False)
        unauth = replay_mod.replay(instance, identity=None,
                                   scope_gate=scope_gate, send_fn=send_fn, confirm=False)
        verdict = _forge_verdict(instance, forged, base, unauth)
        return {
            "ran": True,
            "forge": True,
            "top": verdict,
            "identities_used": {"forged": (forged_identity or {}).get("name"),
                                "base": (base_identity or {}).get("name")},
        }
    except Exception:
        return None
