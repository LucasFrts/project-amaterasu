"""Method / API-version confusion authz oracle.

An authz control enforced on the CANONICAL request is bypassed by a different
HTTP method, a method-override header, or a different API-version / mount path.
We replay the object request across read-only variants and confirm ONLY on a
differential: a variant REACHES authorized object data (2xx + object body) that
the canonical request is DENIED (4xx / DENY_STATUS, or a materially lesser body
with body_similarity < BODY_SIM_THRESHOLD).

READ-ONLY ROE: confirmation fires only GET/HEAD wire methods, method-override
headers with READ values (GET/HEAD), and version/mount path swaps. A write-verb
variant (PUT/DELETE/PATCH/POST, or an override header naming one) is NEVER
auto-fired — it is surfaced as a `suggested_human_variants` next step only.

FP-safety rests on a differential, mirroring the JWT forge_differential:
  * variant returns the SAME data as canonical (sim >= threshold) -> NOT confirmed
  * no canonical-DENIED baseline (canonical already fully authorized, or the
    canonical replay was refused / never established) -> NOT confirmed
  * variant itself not authorized (non-2xx, or empty body) -> NOT confirmed
"""
from amaterasu.agent import impact_validation as iv
from amaterasu.agent.config import BODY_SIM_THRESHOLD


class _Gate:
    def allows(self, url):  # permissive scope gate for these unit tests
        return True


def _idty(name, cookie_val):
    return {"name": name, "cookies": {"sid": cookie_val}}


OBJ = '{"id": 42, "owner": "victim", "ssn": "111-22-3333", "balance": 9000, "notes": "secret"}'
DENIED = '{"error": "forbidden"}'


# ── vulnerable servers ────────────────────────────────────────────────────────

def _version_bypass_send():
    """Canonical GET /api/v2/orders/42 -> 403; the stale /api/v1/orders/42
    forgot to port the authz check and returns the object."""
    calls = []

    def send(method, url, headers, body):
        calls.append((method, url, dict(headers or {})))
        if "/v1/" in url:
            return {"status": 200, "headers": {}, "body": OBJ}
        return {"status": 403, "headers": {}, "body": DENIED}
    send.calls = calls
    return send


def _method_override_bypass_send():
    """Canonical GET -> 403, but the authz middleware only guards literal GET;
    an X-HTTP-Method-Override: HEAD slips past routing and the handler still
    returns the body."""
    calls = []

    def send(method, url, headers, body):
        h = dict(headers or {})
        calls.append((method, url, h))
        has_override = any(k.lower() in ("x-http-method-override", "x-method-override",
                                         "x-http-method") for k in h)
        if has_override:
            return {"status": 200, "headers": {}, "body": OBJ}
        return {"status": 403, "headers": {}, "body": DENIED}
    send.calls = calls
    return send


# ── confirms ───────────────────────────────────────────────────────────────────

def test_confirms_bac_on_version_path_bypass():
    send = _version_bypass_send()
    r = iv.method_version_differential(
        {"vuln_class": "bola", "url": "https://h.t/api/v2/orders/42", "method": "GET"},
        identity=_idty("attacker", "a"), scope_gate=_Gate(), send_fn=send)
    assert r is not None and r["ran"] is True
    top = r["top"]
    assert top["confidence"] == "strong"
    assert top["vuln_class"] == "broken-access-control"
    assert top["replay_as"] == "method-version-confusion"
    assert top["variant"]["kind"] == "version"
    assert top["canonical_status"] == 403
    assert top["variant_status"] == 200


def test_confirms_bac_on_method_override_bypass():
    send = _method_override_bypass_send()
    r = iv.method_version_differential(
        {"vuln_class": "access control", "url": "https://h.t/api/me/42", "method": "GET"},
        identity=_idty("attacker", "a"), scope_gate=_Gate(), send_fn=send)
    assert r is not None and r["ran"] is True
    assert r["top"]["confidence"] == "strong"
    assert r["top"]["variant"]["kind"] in ("override", "method")


# ── FP-safety 1: variant returns the SAME data as canonical -> NOT confirmed ────

def test_not_confirmed_when_variant_same_as_canonical():
    def send(method, url, headers, body):
        # every method/version/path returns the SAME public object -> uniform access
        return {"status": 200, "headers": {}, "body": OBJ}
    r = iv.method_version_differential(
        {"vuln_class": "idor", "url": "https://h.t/api/v2/orders/42", "method": "GET"},
        identity=_idty("attacker", "a"), scope_gate=_Gate(), send_fn=send)
    assert r is not None and r["ran"] is True
    assert r["top"] is None or r["top"]["confidence"] == "none"


# ── FP-safety 2: canonical already authorized (no denial to bypass) -> NOT conf ─

def test_not_confirmed_when_canonical_authorized():
    def send(method, url, headers, body):
        # canonical path returns the full object; a variant returns a DIFFERENT
        # (but legitimately accessible) object -> no control was bypassed.
        if "/v1/" in url:
            return {"status": 200, "headers": {}, "body": '{"id": 7, "other": "thing"}'}
        return {"status": 200, "headers": {}, "body": OBJ}
    r = iv.method_version_differential(
        {"vuln_class": "bola", "url": "https://h.t/api/v2/orders/42", "method": "GET"},
        identity=_idty("attacker", "a"), scope_gate=_Gate(), send_fn=send)
    assert r is not None and r["ran"] is True
    # canonical is a full 2xx and NOT materially lesser than the variant -> no bypass
    assert r["top"] is None or r["top"]["confidence"] == "none"


# ── FP-safety 3: no canonical baseline established (refused) -> None (fall back) ─

def test_falls_back_when_canonical_refused():
    gate_calls = {"n": 0}

    class _DenyGate:
        def allows(self, url):
            # refuse the canonical object url so no baseline is established
            gate_calls["n"] += 1
            return False
    r = iv.method_version_differential(
        {"vuln_class": "idor", "url": "https://h.t/api/v2/orders/42", "method": "GET"},
        identity=_idty("attacker", "a"), scope_gate=_DenyGate(),
        send_fn=lambda *a, **k: {"status": 200, "body": OBJ})
    assert r is None  # could not test -> fall back to pure-LLM validate


# ── FP-safety 4: variant denied too -> NOT confirmed ───────────────────────────

def test_not_confirmed_when_variant_also_denied():
    def send(method, url, headers, body):
        return {"status": 403, "headers": {}, "body": DENIED}
    r = iv.method_version_differential(
        {"vuln_class": "bola", "url": "https://h.t/api/v2/orders/42", "method": "GET"},
        identity=_idty("attacker", "a"), scope_gate=_Gate(), send_fn=send)
    assert r is not None and r["ran"] is True
    assert r["top"] is None or r["top"]["confidence"] == "none"


# ── READ-ONLY ROE: no mutating wire verb is ever sent ──────────────────────────

def test_sends_only_read_only_verbs():
    send = _version_bypass_send()
    iv.method_version_differential(
        {"vuln_class": "idor", "url": "https://h.t/api/v2/orders/42", "method": "GET"},
        identity=_idty("attacker", "a"), scope_gate=_Gate(), send_fn=send)
    assert send.calls, "expected at least the canonical + variant sends"
    assert all(m in ("GET", "HEAD") for (m, _u, _h) in send.calls), \
        f"mutating wire verb sent: {[m for m, _u, _h in send.calls]}"


def test_override_header_values_are_read_only():
    """No auto-fired request may carry a method-override header naming a WRITE verb."""
    send = _version_bypass_send()
    iv.method_version_differential(
        {"vuln_class": "idor", "url": "https://h.t/api/me/42", "method": "GET"},
        identity=_idty("attacker", "a"), scope_gate=_Gate(), send_fn=send)
    write = {"PUT", "DELETE", "PATCH", "POST"}
    for _m, _u, h in send.calls:
        for k, v in h.items():
            if k.lower() in ("x-http-method-override", "x-method-override", "x-http-method"):
                assert str(v).upper() not in write, f"write-verb override auto-fired: {k}:{v}"


def test_write_verb_variants_offered_as_human_next_step():
    """A confirmed finding surfaces write-verb variants as a human-run suggestion,
    never auto-fired."""
    send = _version_bypass_send()
    r = iv.method_version_differential(
        {"vuln_class": "bola", "url": "https://h.t/api/v2/orders/42", "method": "GET"},
        identity=_idty("attacker", "a"), scope_gate=_Gate(), send_fn=send)
    suggestions = r["top"].get("suggested_human_variants") or []
    assert suggestions, "expected write-verb variants surfaced for a human"
    verbs = " ".join(str(s) for s in suggestions).upper()
    assert any(w in verbs for w in ("PUT", "DELETE", "PATCH"))


# ── variant generation is read-only + bounded ─────────────────────────────────

def test_read_only_variants_never_use_a_write_verb():
    inst = {"method": "GET", "url": "https://h.t/api/v2/orders/42", "headers": {}, "body": None}
    variants = list(iv._mv_read_only_variants(inst))
    assert variants, "expected generated variants"
    for vinst, meta in variants:
        assert str(vinst["method"]).upper() in ("GET", "HEAD")
        for k, v in (vinst.get("headers") or {}).items():
            if k.lower() in ("x-http-method-override", "x-method-override", "x-http-method"):
                assert str(v).upper() in ("GET", "HEAD")
    assert len(variants) <= iv.MV_MAX_VARIANTS


def test_path_variants_cover_version_and_mount_swaps():
    pv = {label for _u, label in iv._mv_path_variants("https://h.t/api/v2/orders/42")}
    joined = " ".join(pv)
    assert "version" in joined          # v2 -> v1/v3 etc.
    assert "mount" in joined            # /api -> /rest


# ── _mv_verdict unit: version swap requires a HARD-denied canonical ────────────

def test_version_variant_needs_hard_denied_canonical_not_merely_lesser():
    """A version swap legitimately returns a different representation; to avoid a
    FP we require the canonical to be HARD-denied (4xx) for a version/mount
    variant, not merely a smaller 2xx body."""
    inst = {"method": "GET", "url": "https://h.t/api/v2/orders/42"}
    canonical = {"status": 200, "body": '{"id": 42}'}             # small but authorized
    variant = {"status": 200, "body": OBJ}                        # bigger, different
    v = iv._mv_verdict(inst, canonical, variant, {"kind": "version", "label": "version v2->v1"})
    assert v["confidence"] == "none"


def test_method_variant_confirms_on_materially_lesser_canonical():
    """For a same-path method/override variant, a materially lesser canonical body
    (sim < threshold, shorter) IS a confirmable differential."""
    inst = {"method": "GET", "url": "https://h.t/api/me/42"}
    canonical = {"status": 200, "body": '{"id": 42}'}            # redacted / lesser
    variant = {"status": 200, "body": OBJ}                       # full object
    v = iv._mv_verdict(inst, canonical, variant, {"kind": "override", "label": "X-HTTP-Method-Override:HEAD"})
    assert v["confidence"] == "strong"


# ── wiring through impact_check (authz candidate, unauth/cross leg denied) ──────

def test_method_version_arm_wired_into_impact_check():
    """impact_check runs the method/version arm additively: a denied unauth/cross
    canonical that a variant bypasses becomes the top verdict."""
    def send(method, url, headers, body):
        h = dict(headers or {})
        cookie = h.get("Cookie", "")
        # owner (sid=own) is authorized everywhere (owns the object)
        if cookie == "sid=own":
            return {"status": 200, "headers": {}, "body": OBJ}
        # everyone else is denied on the canonical v2 path ...
        if "/v1/" in url:
            # ... but the stale v1 route leaks the object to anyone
            return {"status": 200, "headers": {}, "body": OBJ}
        return {"status": 403, "headers": {}, "body": DENIED}
    r = iv.impact_check(
        {"vuln_class": "idor", "url": "https://h.t/api/v2/orders/42", "method": "GET",
         "identity": "alice"},
        theory=None,
        identities=[_idty("alice", "own"), _idty("bob", "oth")],
        scope_gate=_Gate(), send_fn=send)
    assert r["ran"] is True
    assert r.get("method_version") is not None
    assert r["method_version"]["confidence"] == "strong"
    assert r["top"]["replay_as"] == "method-version-confusion"
