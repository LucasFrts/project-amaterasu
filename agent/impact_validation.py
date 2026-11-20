"""Slice 4: deterministic impact-bet validation.

Give the autonomous validate phase a deterministic own/cross/unauth authorization
replay for authz-class candidates. The theory PROPOSES impact (impact_bet); this
module CONFIRMS access via replay + diff.classify; the 7-Q LLM gate still OWNS the
final promote. Fully deterministic, fail-safe (never raises), egress-only transport.
"""
from __future__ import annotations

from amaterasu.agent import replay as replay_mod, diff as diff_mod
from amaterasu.agent.config import BODY_SIM_THRESHOLD, DENY_STATUS

# Trusted-identity headers: headers an app MIGHT (wrongly) trust to establish the
# caller's identity instead of doing real auth. Sending one claiming the VICTIM,
# from the OWNER's own session, and getting the victim's data back = broken access
# control via a trusted header ("Dennys" / header-only-auth). Distinct from byp4xx,
# which only covers forbidden-PATH bypass (405/403 verb tricks) — NOT identity trust.
TRUSTED_IDENTITY_HEADERS = (
    "X-User-Id", "X-User", "X-Forwarded-User", "X-Forwarded-For",
    "X-Remote-User", "X-Authenticated-User",
)
# Victim-identifier fields, most-specific first: an explicit id beats a username
# beats a display name. Generic — read off the registered AuthContext, never a
# target-specific constant.
_VICTIM_ID_FIELDS = ("user_id", "uid", "id", "account_id", "sub", "username",
                     "email", "name")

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


def _victim_id(other: dict) -> str:
    """The victim's identity value to assert via a trusted header, read off the
    OTHER (victim) AuthContext. Prefers an explicit id, falls back to a
    username/name. "" when nothing usable is present (arm then self-skips)."""
    for k in _VICTIM_ID_FIELDS:
        v = (other or {}).get(k)
        if v not in (None, ""):
            return str(v)
    return ""


def _spoofed_instance(instance: dict, header: str, value: str) -> dict:
    """The owner's own request, plus a trusted-identity header claiming the victim.
    Everything else (method/url/body/base headers) is the owner's — only identity
    is being spoofed via the header."""
    inst = dict(instance)
    inst["headers"] = {**(instance.get("headers") or {}), header: value}
    return inst


def _score_spoof(header, victim_id, own_body, victim_body, spoofed) -> dict | None:
    """3-way-differential verdict for ONE trusted header. CONFIRMED (strong) only
    when the spoofed response (S) is a 2xx that (a) DIFFERS from the owner's own
    baseline (O) — the header was honored, not ignored — AND (b) MATCHES the
    victim's own legit response (V) — we got the victim's real object, not an error
    page that merely echoed the header. Returns None otherwise (FP-safe)."""
    if not isinstance(spoofed, dict) or spoofed.get("refused"):
        return None
    status = int(spoofed.get("status", 0) or 0)
    if not (200 <= status < 300) or status in DENY_STATUS:
        return None  # a 401/403/denial means the header was NOT trusted
    s_body = str(spoofed.get("body", "") or "")
    sim_vs_own = diff_mod.body_similarity(s_body, own_body)       # must be LOW
    sim_vs_victim = diff_mod.body_similarity(s_body, victim_body)  # must be HIGH
    if not (sim_vs_own < BODY_SIM_THRESHOLD
            and sim_vs_victim >= BODY_SIM_THRESHOLD):
        return None
    return {
        "vuln_class": "broken-access-control",
        "replay_as": "spoofed-identity-header",
        "header": header,
        "victim_id": victim_id,
        "confidence": "strong",
        "replay_status": status,
        "sim_vs_own": round(sim_vs_own, 3),
        "sim_vs_victim": round(sim_vs_victim, 3),
        "why": (f"as the OWNER with '{header}: {victim_id}' the server returned the "
                f"VICTIM's data (body sim {sim_vs_victim:.2f} vs victim, "
                f"{sim_vs_own:.2f} vs own) -> identity trusted from a request header "
                f"-> broken access control (header-only-auth)"),
    }


def spoof_header_arm(instance, owner, other, *, own_body, cross_resp,
                     scope_gate, send_fn) -> dict | None:
    """Spoofed-identity-header (trusted-header BOLA) arm. Replays the owner's own
    request adding each trusted-identity header claiming the VICTIM, and confirms on
    a 3-way differential (own baseline O vs spoofed S vs victim's legit data V).
    Reuses the already-sent own (O) + cross (V) responses from the replay matrix —
    only the spoofed leg sends new traffic, and only GET/idempotent (confirm=False).
    Degrades to None when there is no victim identity / id, no victim legit baseline,
    or no real per-identity differential to prove. Never raises here (caller guards)."""
    if other is None:
        return None
    victim_id = _victim_id(other)
    if not victim_id:
        return None
    # V: the victim's OWN authenticated response at this endpoint (the cross leg).
    if not isinstance(cross_resp, dict) or cross_resp.get("refused") \
            or "body" not in cross_resp:
        return None
    victim_body = str(cross_resp.get("body", "") or "")
    # A real per-identity differential must exist: if the owner and the victim see
    # the SAME data at this endpoint (O ~ V), it is identity-agnostic (public /
    # same-for-all) and no spoof could be PROVEN — only guessed. Refuse to confirm.
    if diff_mod.body_similarity(own_body, victim_body) >= BODY_SIM_THRESHOLD:
        return None
    for header in TRUSTED_IDENTITY_HEADERS:
        spoofed = replay_mod.replay(
            _spoofed_instance(instance, header, victim_id),
            identity=owner, scope_gate=scope_gate, send_fn=send_fn, confirm=False)
        v = _score_spoof(header, victim_id, own_body, victim_body, spoofed)
        if v is not None:
            return v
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
    # Spoofed-identity-header (trusted-header BOLA) arm. Additive: reuses the own
    # baseline + the already-sent cross (victim) response; the only new traffic is
    # the idempotent spoofed leg. A confirmed header-trust finding is top-severity,
    # so it leads the verdict list (becomes `top`). Fail-safe: never sinks the run.
    spoof = None
    try:
        spoof = spoof_header_arm(
            instance, owner, other, own_body=str(own.get("body", "")),
            cross_resp=matrix.get("cross"), scope_gate=scope_gate, send_fn=send_fn)
    except Exception:
        spoof = None
    if spoof is not None:
        verdicts = [spoof] + list(verdicts)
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
        "spoof_header": spoof,
    }
