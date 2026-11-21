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
    # Missing-auth BAC family. A measured run (19% eval, 64f95da) skipped a
    # candidate labelled "missing-authentication / sensitive info disclosure
    # (admin config endpoint unauth)" as not_authz while its byte-for-byte twin
    # "...broken-access-control (missing auth on admin endpoint)" RAN — the matcher
    # keyed on the wording, not the vuln. These phrasings are the SAME BAC the
    # own/cross/unauth replay proves directly (an unauthenticated leg that reads
    # protected data IS the impact evidence). Specific enough that no injection/XSS
    # label matches; the replay stays FP-safe (confirms only on a real differential).
    # Full-word forms only: a truncated "missing auth" would also match the config
    # note "missing authorization header", which test_impact_validation_reach pins as
    # NOT an authz-class finding — the whole word "authentication"/"unauthenticated"
    # keeps the match specific to a real missing-auth BAC.
    "missing authentication", "missing-authentication",
    "unauthenticated access", "unauthenticated admin", "unauthenticated api",
    "forced browsing", "insecure direct object",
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


# --- evidence-text authz intake ---------------------------------------------
# The hunter routinely labels a real missing-auth BAC / anonymous-access / IDOR
# candidate with a bare class ("info-disclosure", "security-misconfiguration",
# "sqlite-error-leak") while the AUTHZ signal lives in the reasoning/evidence
# TEXT, not the class label. Keying intake off the label alone skipped those as
# not_authz, so they never reached the own/cross/unauth replay (BAC flat; the
# spoof/method_version arms starved). We widen intake by reading the candidate's
# text fields, but ONLY confirm authz-eligibility on BOTH halves of the claim:
#   (1) an UNAUTHENTICATED-ACCESS token, AND
#   (2) a PROTECTED-RESOURCE / CROSS-USER token.
# Requiring both is the FP guard — a lone unauth 500 error-leak on a PUBLIC
# endpoint, or a csrf "requires no token", carries only half and stays skipped.
_EVIDENCE_TEXT_FIELDS = (
    "evidence", "poc", "reasoning", "summary", "impact", "impact_bet", "detail",
)
# Half 1: the request reached the resource WITHOUT authenticating.
_UNAUTH_ACCESS_TOKENS = (
    "unauthenticated", "anonymous", "without any token", "no auth", "no session",
)
# Half 2a: whole-word protected-resource / cross-user vocabulary.
_PROTECTED_RESOURCE_WORD_TOKENS = (
    "admin", "protected", "missing authz", "access control",
    "other user", "another user",
)
# Half 2b: path-shaped protected-resource signals (substring, not word-bounded).
_PROTECTED_RESOURCE_PATH_TOKENS = ("/rest/admin", "/admin/")


def _evidence_signals_authz(cand) -> bool:
    """True ONLY when the candidate's present text fields carry BOTH an
    unauthenticated-access token AND a protected-resource / cross-user token.
    Generic authz vocabulary (never target-specific). FP-safe by construction:
    a half-signal (lone unauth error-leak on a public endpoint, or a lone
    "no token" csrf note) returns False."""
    import re
    if not isinstance(cand, dict):
        return False
    parts = []
    for f in _EVIDENCE_TEXT_FIELDS:
        v = cand.get(f)
        if v in (None, ""):
            continue
        parts.append(str(v))
    if not parts:
        return False
    text = " ".join(parts).lower()

    def _word(tok):
        return re.search(r"\b" + re.escape(tok) + r"\b", text) is not None

    if not any(_word(tok) for tok in _UNAUTH_ACCESS_TOKENS):
        return False
    protected = (
        any(_word(tok) for tok in _PROTECTED_RESOURCE_WORD_TOKENS)
        or any(tok in text for tok in _PROTECTED_RESOURCE_PATH_TOKENS)
        # an id-in-path pattern (/123, /users/42, /v2/orders/9001) — a per-object
        # reference is itself a cross-user / protected-object signal.
        or re.search(r"/\d+(?:[/?#]|$|\b)", text) is not None
    )
    return protected


def _is_authz_candidate(cand) -> bool:
    """Candidate-level authz-eligibility: the pure class label OR the evidence
    text. This is the real intake decision; `_is_authz` stays the pure string
    helper (still used for the class half)."""
    vc = cand.get("vuln_class") if isinstance(cand, dict) else None
    return _is_authz(vc) or _evidence_signals_authz(cand)


def skip_reason(cand: dict, *, identities, send_fn) -> str | None:
    """Why impact_check will not run for this candidate, or None if it will.

    Exists so a skip is ATTRIBUTABLE: silence here previously read the same
    whether no authz candidate ever arrived or the matcher was broken, which is
    exactly how this module stayed dead across releases."""
    if send_fn is None:
        return "no_transport"
    if not [c for c in (identities or []) if isinstance(c, dict)]:
        return "no_identities"
    if not _is_authz_candidate(cand):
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
        if not _is_authz_candidate(cand):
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
    # Method / API-version-confusion arm. Additive: reuses the already-sent
    # canonical responses from the matrix (unauth preferred over cross — an
    # unauth bypass is the stronger impact), only the read-only variant legs send
    # new traffic. A confirmed bypass is top-severity, so it leads the verdict
    # list. Fail-safe: never sinks the run.
    mv = None
    try:
        for cand_identity, canonical_slot in ((None, "unauth"), (other, "cross")):
            canonical_resp = matrix.get(canonical_slot)
            mv = method_version_arm(instance, cand_identity, canonical_resp=canonical_resp,
                                    scope_gate=scope_gate, send_fn=send_fn)
            if mv is not None:
                break
    except Exception:
        mv = None
    if mv is not None:
        verdicts = [mv] + list(verdicts)
    # Mass-assignment privilege-escalation arm. Additive: fires ONLY when the
    # candidate carries a battery-detected escalation descriptor (never a
    # speculative privileged-field write on a generic authz lead). The single
    # sanctioned minimal-write is on the owner's OWN object; confirmation is the
    # before/after unlocked-privilege differential. Leads the verdict list on a
    # strong confirm. Fail-safe: never sinks the run.
    ma = None
    try:
        ma = mass_assign_arm(cand, instance, owner, scope_gate=scope_gate, send_fn=send_fn)
    except Exception:
        ma = None
    if ma is not None:
        verdicts = [ma] + list(verdicts)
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
        "method_version": mv,
        "mass_assign": ma,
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


# --- mass-assignment privilege-escalation differential ----------------------
# Additive, self-contained path for a MASS-ASSIGNMENT escalation (the battery
# `iiv-privileged-field` probe set `role`/`isAdmin`/`admin` on the agent's OWN
# object via a minimal-write). The `invalid-accepted` oracle already proves the
# field was ACCEPTED/persisted -- it does NOT prove authorization CHANGED. This
# arm proves that with a TEMPORAL differential on the SAME agent identity: read a
# privileged endpoint BEFORE the escalating write (pre-escalation baseline) and
# AFTER it (escalated), and confirm ONLY when the escalated read unlocks a
# privileged response the pre-escalation read was DENIED or got a lesser body for.
# Same verdict shape + FP bar as the JWT `forge_differential` above; the
# "escalation" here lives in server STATE, not a forged credential, so the
# contrast is pre-write vs post-write rather than forged-identity vs base-identity.
# ROE: the only write is the probe's own minimal-write on the agent's OWN object
# (performed by the injected `escalate_fn`); every replay leg is an idempotent
# READ of the privileged endpoint.


def _mass_assign_verdict(instance: dict, escalated: dict, base: dict,
                         unauth: dict | None = None) -> dict:
    """Confirm a mass-assignment ONLY on the unlocked-privilege differential.
    Deterministic. Mirrors `_forge_verdict`: `base` is the pre-escalation read,
    `escalated` is the post-escalation read of the SAME privileged endpoint as
    the SAME agent identity.

    strong  iff the post-escalation read is AUTHORIZED (2xx with a body) AND the
            pre-escalation read did NOT reach the same authorized response -- i.e.
            pre was denied (4xx) OR got a materially different (lesser) body.
    none    when the escalated side is not authorized (escalation bought nothing),
            when the pre-escalation read was never established (we could not test
            the differential), or when pre reaches the SAME authorized response
            (the field was accepted but authorization DID NOT change). "2xx on the
            PATCH" / field accepted alone is NEVER a confirm.
    """
    from amaterasu.agent import diff as diff_mod
    from amaterasu.agent.config import BODY_SIM_THRESHOLD, DENY_STATUS

    es, eb = _fv_status(escalated), _fv_body(escalated)
    bs, bb = _fv_status(base), _fv_body(base)
    ev = {"vuln_class": "mass-assignment", "escalated_status": es, "base_status": bs}

    if not (200 <= es < 300) or not eb:
        return {**ev, "confidence": "none",
                "why": f"escalation did not unlock privileged access (status {es})"}
    # The pre-escalation contrast MUST have been genuinely established; a
    # refused/empty pre-read means we could NOT test the differential.
    if not isinstance(base, dict) or base.get("refused") or "body" not in base:
        return {**ev, "confidence": "none",
                "why": "pre-escalation baseline not established; differential untestable"}

    sim = diff_mod.body_similarity(eb, bb)
    ev["base_escalated_body_sim"] = round(sim, 3)
    if (200 <= bs < 300) and sim >= BODY_SIM_THRESHOLD:
        # the pre-escalation identity already reaches the same authorized
        # response: the field was accepted but authorization DID NOT change.
        return {**ev, "confidence": "none",
                "why": "pre-escalation identity reaches the same response; authz unchanged"}

    base_denied = bs in DENY_STATUS or bs >= 400
    materially_lesser = sim < BODY_SIM_THRESHOLD
    if base_denied or materially_lesser:
        ua = _fv_status(unauth) if unauth else None
        return {**ev, "confidence": "strong", "unauth_status": ua,
                "replay_as": "mass-assignment-privesc-diff",
                "why": (f"mass-assignment of a privileged field unlocked privileged "
                        f"access (status {es}) the pre-escalation identity (status "
                        f"{bs}, body sim {sim:.2f}) could not reach")}
    return {**ev, "confidence": "none",
            "why": "no privilege differential before vs after the mass-assignment"}


def mass_assign_differential(cand: dict, *, identity, escalate_fn, priv_cand=None,
                             scope_gate, send_fn) -> dict | None:
    """Differential confirmation for a mass-assignment privilege escalation.

    Reads a privileged endpoint as the agent's OWN identity, runs `escalate_fn`
    (the probe's minimal-write that sets the privileged field on the agent's own
    object -- ROE: own object only), re-reads the SAME privileged endpoint, then
    applies `_mass_assign_verdict`. The read target is `priv_cand` when supplied
    (a distinct privileged/admin resource, reusing the authz candidate surface),
    else `cand` itself; the read is always forced to an idempotent GET -- the
    differential tests READ access to a privileged resource, never re-fires the
    target's own write verb.

    Returns a verdict dict when the check RAN (verdict may be `confidence=none`),
    or None when it could not run (no `escalate_fn`, un-buildable instance, the
    pre-escalation read was refused / established no baseline, or the escalating
    write was rejected / not performed). Never raises; egress-only transport."""
    try:
        if escalate_fn is None:
            return None
        target = priv_cand if isinstance(priv_cand, dict) else cand
        instance = _build_instance(target, seed_url=str((target or {}).get("seed_url", "")))
        if instance is None:
            return None
        # Force an idempotent GET read of the privileged endpoint (never re-fire
        # the write verb): we are testing READ access the escalation unlocks.
        read_instance = {**instance, "method": "GET", "body": None}
        base = replay_mod.replay(read_instance, identity=identity,
                                 scope_gate=scope_gate, send_fn=send_fn, confirm=False)
        if not isinstance(base, dict) or base.get("refused") or "body" not in base:
            # pre-escalation read out-of-scope / refused / no response -> the
            # differential is untestable -> fall back (never a false strong).
            return None
        # Perform the escalating minimal-write on the agent's OWN object. A falsy
        # return means the privileged field was NOT accepted -> no escalation to
        # confirm. Fail-safe: a raising escalate_fn is treated as "not performed".
        try:
            wrote = escalate_fn()
        except Exception:
            wrote = None
        if not wrote:
            return None
        escalated = replay_mod.replay(read_instance, identity=identity,
                                      scope_gate=scope_gate, send_fn=send_fn, confirm=False)
        if not isinstance(escalated, dict) or escalated.get("refused") \
                or "body" not in escalated:
            return None
        verdict = _mass_assign_verdict(read_instance, escalated, base)
        return {
            "ran": True,
            "mass_assign": True,
            "top": verdict,
            "identity_used": (identity or {}).get("name"),
        }
    except Exception:
        return None


def _mass_assign_write_instance(instance: dict, esc: dict) -> dict | None:
    """The minimal-write that sets the privileged field on the OWNER's OWN object
    (ROE: own object only). Built from the battery-detected escalation descriptor
    `esc` = {field, value, method?, url?, body?}; defaults to a JSON PATCH of
    {field: value} against the candidate's own URL. None when no field is named."""
    field = str((esc or {}).get("field") or "").strip()
    if not field:
        return None
    method = str((esc or {}).get("method") or "PATCH").upper()
    url = str((esc or {}).get("url") or (instance or {}).get("url") or "").strip()
    if not url:
        return None
    body = esc.get("body")
    if body is None:
        import json as _json
        body = _json.dumps({field: esc.get("value")})
    headers = dict((instance or {}).get("headers") or {})
    headers.setdefault("Content-Type", "application/json")
    return {"method": method, "url": url, "headers": headers, "body": body}


def mass_assign_arm(cand, instance, owner, *, scope_gate, send_fn) -> dict | None:
    """Mass-assignment privilege-escalation differential arm, wired into `_run`.

    Fires ONLY when the candidate carries a battery-detected escalation descriptor
    (`cand['escalation']` = {field, value, ...}) — a generic authz lead never
    triggers a speculative privileged-field write. Builds the escalate_fn (the
    minimal-write setting that field on the owner's OWN object) and runs
    `mass_assign_differential`, which reads the privileged endpoint before/after
    and confirms ONLY on the unlocked-privilege differential. Returns the strong
    verdict (to lead the verdict list) or None. Never raises here (caller guards)."""
    esc = cand.get("escalation") if isinstance(cand, dict) else None
    if not isinstance(esc, dict) or not esc.get("field"):
        return None
    write_instance = _mass_assign_write_instance(instance, esc)
    if write_instance is None:
        return None

    def _escalate():
        # The single sanctioned minimal-write on the owner's own object. True only
        # when the privileged field was ACCEPTED (2xx); a refused/non-2xx write
        # means there is no escalation to confirm.
        r = replay_mod.replay(write_instance, identity=owner, scope_gate=scope_gate,
                              send_fn=send_fn, confirm=True)
        if not isinstance(r, dict) or r.get("refused"):
            return False
        return 200 <= _fv_status(r) < 300

    res = mass_assign_differential(cand, identity=owner, escalate_fn=_escalate,
                                   scope_gate=scope_gate, send_fn=send_fn)
    if not isinstance(res, dict):
        return None
    top = res.get("top") or {}
    if top.get("confidence") != "strong":
        return None
    return dict(top)


# --- method / API-version confusion authz differential ----------------------
# Additive, self-contained path mirroring forge_differential above. The claim:
# an authz control enforced on the CANONICAL request is BYPASSED by a different
# HTTP method, a method-override header, or a different API-version / mount path.
# We replay the object request across READ-ONLY variants and confirm ONLY on a
# differential — a variant REACHES authorized object data (2xx + object body)
# that the canonical request is DENIED (4xx / DENY_STATUS, or a materially
# lesser body, body_similarity < BODY_SIM_THRESHOLD).
#
# READ-ONLY ROE (CLAUDE.md Safety): confirmation fires only GET/HEAD wire
# methods, method-override headers carrying READ values (GET/HEAD), and
# version/mount path swaps. A write-verb variant (PUT/DELETE/PATCH/POST, or an
# override header naming one) would MUTATE state, so it is NEVER auto-fired —
# it is surfaced in `suggested_human_variants` as a human-run next step
# (arsenal/runner.py run <tool> --confirm), exactly as the aggressive-tool
# playbooks are. replay()'s own destructive gate (NON_IDEMPOTENT_METHODS +
# confirm=False) is the belt to this suspenders: a write wire method is refused
# before any bytes leave even if a bug let one through here.

# Read-only wire-method swaps (GET -> HEAD). OPTIONS omitted: it rarely returns
# object data and only adds noise.
MV_READ_METHOD_SWAPS = ("HEAD",)
# Method-override headers an app MIGHT route on while the authz middleware keys
# off the literal wire method — the classic override-confusion bypass.
MV_OVERRIDE_HEADERS = ("X-HTTP-Method-Override", "X-Method-Override", "X-HTTP-Method")
# ONLY read verbs are auto-sent as override values (ROE). Write verbs go to the
# human-suggested list, never fired.
MV_OVERRIDE_READ_VALUES = ("HEAD",)
MV_WRITE_VERBS = ("PUT", "DELETE", "PATCH", "POST")
# Common API mount swaps: a parallel mount of the same resource whose authz was
# never ported. Ordered pairs (from -> to).
MV_MOUNT_PAIRS = (("api", "rest"), ("rest", "api"), ("api", "internal"),
                  ("v1", "internal"))
# Version segments to try when the canonical path carries a /vN/ segment.
MV_VERSION_TARGETS = (1, 2, 3)
MV_MAX_VARIANTS = 12   # bound the traffic per candidate


def _mv_split_version(path: str):
    """(prefix, version_number, suffix) for the FIRST `/vN/` path segment, else
    None. Self-contained (does not import api_version's private helper) so this
    block stays localized and immune to sibling edits there."""
    import re as _re
    segs = str(path or "").split("/")
    for i, seg in enumerate(segs):
        m = _re.match(r"^v(\d+)$", seg)
        if m:
            return "/".join(segs[:i]), int(m.group(1)), "/".join(segs[i + 1:])
    return None


def _mv_rebuild(parts, new_path: str) -> str:
    from urllib.parse import urlunsplit
    if not parts.scheme and not parts.netloc:
        return new_path
    return urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, parts.fragment))


def _mv_path_variants(url: str) -> list:
    """Read-only version/mount path swaps for `url`: (new_url, label) pairs. Pure;
    never includes the original path. Bounded, deduped."""
    from urllib.parse import urlsplit
    parts = urlsplit(str(url or ""))
    path = parts.path or ""
    out: list = []
    seen = set()

    def _emit(new_path, label):
        if not new_path or new_path == path:
            return
        u = _mv_rebuild(parts, new_path)
        if u in seen:
            return
        seen.add(u)
        out.append((u, label))

    sv = _mv_split_version(path)
    if sv is not None:
        prefix, cur, suffix = sv
        for target in MV_VERSION_TARGETS + (cur - 1, cur + 1):
            if target >= 1 and target != cur:
                np = f"{prefix}/v{target}" + (f"/{suffix}" if suffix else "")
                _emit(np, f"version v{cur}->v{target}")
    for a, b in MV_MOUNT_PAIRS:
        seg = f"/{a}/"
        if seg in path:
            _emit(path.replace(seg, f"/{b}/", 1), f"mount /{a}->/{b}")
    return out


def _mv_read_only_variants(instance: dict):
    """Yield (variant_instance, meta) for every READ-ONLY method/override/version
    variant of `instance`. meta = {"kind": "method"|"override"|"version", "label"}.
    Never yields a write wire method or a write-verb override value (ROE)."""
    base_method = str(instance.get("method", "GET")).upper()
    base_url = str(instance.get("url", "") or "")
    base_headers = dict(instance.get("headers") or {})
    body = instance.get("body")
    count = 0

    def _mk(method, url, headers, meta):
        return ({"method": method, "url": url, "headers": headers, "body": body}, meta)

    # 1) wire-method swaps (GET -> HEAD)
    for m in MV_READ_METHOD_SWAPS:
        if m != base_method and count < MV_MAX_VARIANTS:
            yield _mk(m, base_url, dict(base_headers),
                      {"kind": "method", "label": f"{base_method}->{m}"})
            count += 1
    # 2) method-override headers with READ values only
    for hdr in MV_OVERRIDE_HEADERS:
        for val in MV_OVERRIDE_READ_VALUES:
            if count >= MV_MAX_VARIANTS:
                return
            h = dict(base_headers)
            h[hdr] = val
            yield _mk(base_method, base_url, h,
                      {"kind": "override", "label": f"{hdr}:{val}"})
            count += 1
    # 3) version / mount path swaps (wire method unchanged, still read-only)
    for u, label in _mv_path_variants(base_url):
        if count >= MV_MAX_VARIANTS:
            return
        yield _mk(base_method, u, dict(base_headers), {"kind": "version", "label": label})
        count += 1


def _mv_human_variants(instance: dict) -> list:
    """Write-verb variants a HUMAN should run (never auto-fired). Advisory strings
    only — they describe the mutating method/override to try with
    `arsenal/runner.py run <tool> --confirm`, per the ROE above."""
    base_method = str(instance.get("method", "GET")).upper()
    url = str(instance.get("url", "") or "")
    out: list = []
    for verb in MV_WRITE_VERBS:
        out.append(f"wire {verb} {url} (human-run --confirm; mutating)")
    for hdr in MV_OVERRIDE_HEADERS:
        for verb in MV_WRITE_VERBS:
            out.append(f"{base_method} {url} with {hdr}: {verb} (human-run --confirm; mutating)")
    return out


def _mv_verdict(instance: dict, canonical: dict, variant: dict, meta: dict) -> dict:
    """Confirm a method/version-confusion bypass ONLY on the differential.
    Deterministic, mirrors `_forge_verdict`.

    strong  iff the VARIANT reaches authorized object data (2xx + non-empty body)
            AND the CANONICAL is denied for it:
              - version/mount variant: canonical HARD-denied (4xx / DENY_STATUS).
                A different version legitimately returns a different representation,
                so a merely-smaller 2xx canonical is NOT enough — that would FP.
              - method/override variant (SAME path): canonical HARD-denied OR a
                materially LESSER 2xx body (sim < threshold AND shorter) — a
                redacted/partial canonical that the variant unlocks in full.
    none    when the variant is not authorized, when the variant returns the SAME
            data as canonical (sim >= threshold -> control applies uniformly /
            variant bought nothing), when the canonical was never established
            (refused), or when the canonical is a full 2xx that is not materially
            lesser (no denial to bypass). "Variant returned 200" alone is NEVER a
            confirm.
    """
    kind = str((meta or {}).get("kind", ""))
    cs, cb = _fv_status(canonical), _fv_body(canonical)
    vs, vb = _fv_status(variant), _fv_body(variant)
    ev = {"vuln_class": "broken-access-control",
          "replay_as": "method-version-confusion", "variant": meta,
          "canonical_status": cs, "variant_status": vs}

    if not (200 <= vs < 300) or not vb:
        return {**ev, "confidence": "none",
                "why": f"variant did not reach object data (status {vs})"}
    if not isinstance(canonical, dict) or canonical.get("refused") or "body" not in canonical:
        return {**ev, "confidence": "none",
                "why": "canonical response not established; differential untestable"}

    sim = diff_mod.body_similarity(cb, vb)
    ev["canonical_variant_body_sim"] = round(sim, 3)
    if sim >= BODY_SIM_THRESHOLD:
        # variant == canonical: the control (if any) applies to the variant too,
        # or the endpoint is uniformly accessible -> nothing was bypassed.
        return {**ev, "confidence": "none",
                "why": "variant returns the same data as canonical; no bypass"}

    canonical_denied = cs in DENY_STATUS or cs >= 400
    materially_lesser = (200 <= cs < 300) and sim < BODY_SIM_THRESHOLD and len(cb) < len(vb)
    # version/mount swaps change the resource representation legitimately, so only
    # a HARD-denied canonical proves a bypass there; same-path method/override
    # variants may also confirm on a materially-lesser canonical.
    confirm = canonical_denied if kind == "version" else (canonical_denied or materially_lesser)
    if confirm:
        return {**ev, "confidence": "strong",
                "why": (f"a {meta.get('label', kind)} variant reached object data "
                        f"(status {vs}, {len(vb)} bytes) the canonical request is "
                        f"denied (status {cs}, body sim {sim:.2f}) -> authz control "
                        f"bypassed by method/version confusion (broken access control)")}
    return {**ev, "confidence": "none",
            "why": "no authz differential between canonical and variant"}


def method_version_arm(instance: dict, identity, *, canonical_resp, scope_gate,
                       send_fn) -> dict | None:
    """Method/version-confusion arm. Given the already-sent CANONICAL response for
    `identity` (reused from the replay matrix — no re-send), fire each READ-ONLY
    variant for the SAME identity and return the FIRST strong `_mv_verdict`, else
    None. Degrades to None when no canonical baseline was established. Never raises
    here (callers also guard). ROE: only read-only variants are sent; write-verb
    variants ride along as `suggested_human_variants` on a confirmed verdict."""
    if not isinstance(canonical_resp, dict) or canonical_resp.get("refused") \
            or "body" not in canonical_resp:
        return None
    for vinst, meta in _mv_read_only_variants(instance):
        resp = replay_mod.replay(vinst, identity=identity, scope_gate=scope_gate,
                                 send_fn=send_fn, confirm=False)
        v = _mv_verdict(instance, canonical_resp, resp, meta)
        if v.get("confidence") == "strong":
            v["identity"] = (identity or {}).get("name") if identity else "unauth"
            v["suggested_human_variants"] = _mv_human_variants(instance)
            return v
    return None


def method_version_differential(cand: dict, *, identity, scope_gate, send_fn) -> dict | None:
    """Standalone differential for a method/API-version-confusion authz bypass
    (mirrors `forge_differential`). Sends the CANONICAL object request as
    `identity`, then runs the read-only variant arm. Returns a verdict dict when
    the check RAN (verdict may be `confidence=none`), or None when it could not
    run (un-buildable instance, or the canonical replay was refused / established
    no baseline -> fall back to pure-LLM validate). Never raises; egress-only."""
    try:
        instance = _build_instance(cand, seed_url=str(cand.get("seed_url", "")))
        if instance is None:
            return None
        canonical = replay_mod.replay(instance, identity=identity,
                                      scope_gate=scope_gate, send_fn=send_fn, confirm=False)
        if not isinstance(canonical, dict) or canonical.get("refused") or "body" not in canonical:
            return None
        verdict = method_version_arm(instance, identity, canonical_resp=canonical,
                                     scope_gate=scope_gate, send_fn=send_fn)
        return {
            "ran": True,
            "method_version": True,
            "top": verdict,
            "identity": (identity or {}).get("name") if identity else "unauth",
        }
    except Exception:
        return None
