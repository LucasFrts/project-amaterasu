"""Spoofed-identity-header authz oracle (header-only-auth / trusted-header BOLA).

Many apps trust a request HEADER for identity instead of real auth: anyone can
send X-User-Id / X-Forwarded-User / X-Remote-User etc. This arm replays an OWNER's
own-object request but ASSERTS the VICTIM's identity via such a header; the victim's
data coming back = broken access control via trusted header.

FP-safety rests on a 3-WAY DIFFERENTIAL (own baseline O vs spoofed S vs victim's
legit data V):
  CONFIRMED only when  S differs from O  (header is honored, not ignored)
                 AND   S matches V       (we actually got the VICTIM's object,
                                          not an error page that echoed the header)
                 AND   O differs from V  (a real per-identity differential exists)
                 AND   S is 2xx          (not a 401/403 denial).

Distinct from byp4xx (forbidden-PATH 405/403 tricks); this is identity-header TRUST.
"""
from amaterasu.agent import impact_validation as iv


class _Gate:
    def allows(self, url):  # permissive scope gate for these unit tests
        return True


def _idty(name, cookie_val, **extra):
    d = {"name": name, "cookies": {"sid": cookie_val}}
    d.update(extra)
    return d


def _spoof_send_fn(responder):
    """responder(cookie, spoof_header_value) -> body string. The oracle keys the
    returned body on the injected Cookie (identity) AND on whatever trusted-identity
    header the request carried, so we can model a server that trusts the header."""
    calls = []

    def send(method, url, headers, body):
        h = dict(headers or {})
        calls.append((method, url, h))
        cookie = h.get("Cookie", "")
        spoof = None
        for k in iv.TRUSTED_IDENTITY_HEADERS:
            if k in h:
                spoof = h[k]
                break
        return {"status": 200, "headers": {}, "body": responder(cookie, spoof)}
    send.calls = calls
    return send


# ── the vulnerable server: trusts X-User-Id and returns that user's data ──────

def _trusting_server(cookie, spoof):
    # victim id is "4242"; a request that carries any trusted header = victim id
    # (regardless of the owner cookie) gets the VICTIM's data back.
    if spoof == "4242":
        return '{"id": 4242, "email": "victim@corp.tld", "balance": 9000}'
    if cookie == "sid=own":
        return '{"id": 1, "email": "owner@corp.tld", "balance": 10}'
    if cookie == "sid=oth":  # the victim's OWN authenticated response (V)
        return '{"id": 4242, "email": "victim@corp.tld", "balance": 9000}'
    return '{"error": "unauthorized"}'


def test_confirms_bac_when_trusted_header_returns_victim_data():
    send = _spoof_send_fn(_trusting_server)
    r = iv.impact_check(
        {"vuln_class": "bola", "url": "https://h.t/api/me"},
        theory=None,
        identities=[_idty("alice", "own"), _idty("victim", "oth", user_id="4242")],
        scope_gate=_Gate(), send_fn=send)
    assert r["ran"] is True
    spoof = r["spoof_header"]
    assert spoof is not None
    assert spoof["vuln_class"] == "broken-access-control"
    assert spoof["replay_as"] == "spoofed-identity-header"
    assert spoof["header"] in iv.TRUSTED_IDENTITY_HEADERS
    assert spoof["victim_id"] == "4242"
    # a confirmed header-trust finding is the top verdict
    assert r["top"]["replay_as"] == "spoofed-identity-header"


# ── FP-safety 1: header IGNORED (server does real auth) -> S == O -> NOT confirmed

def _ignoring_server(cookie, spoof):
    # the trusted header is ignored entirely; identity comes only from the cookie
    if cookie == "sid=own":
        return '{"id": 1, "email": "owner@corp.tld"}'
    if cookie == "sid=oth":
        return '{"id": 4242, "email": "victim@corp.tld"}'
    return '{"error": "unauthorized"}'


def test_not_confirmed_when_header_ignored():
    send = _spoof_send_fn(_ignoring_server)
    r = iv.impact_check(
        {"vuln_class": "idor", "url": "https://h.t/api/me"},
        theory=None,
        identities=[_idty("alice", "own"), _idty("victim", "oth", user_id="4242")],
        scope_gate=_Gate(), send_fn=send)
    assert r["ran"] is True
    assert r["spoof_header"] is None            # S == O -> header ignored -> no leak


# ── FP-safety 2: header ECHOED into an error page -> S != O but S != V -> NOT conf

def _echo_error_server(cookie, spoof):
    if spoof is not None:
        # a different body (not own), but it's an ERROR that merely echoes the id,
        # NOT the victim's real object. 3-way differential kills this.
        return '{"error": "no such user", "requested": "%s", "trace": "abc123"}' % spoof
    if cookie == "sid=own":
        return '{"id": 1, "email": "owner@corp.tld", "balance": 10}'
    if cookie == "sid=oth":
        return '{"id": 4242, "email": "victim@corp.tld", "balance": 9000}'
    return '{"error": "unauthorized"}'


def test_not_confirmed_when_header_echoed_into_error_page():
    send = _spoof_send_fn(_echo_error_server)
    r = iv.impact_check(
        {"vuln_class": "access control", "url": "https://h.t/api/me"},
        theory=None,
        identities=[_idty("alice", "own"), _idty("victim", "oth", user_id="4242")],
        scope_gate=_Gate(), send_fn=send)
    assert r["ran"] is True
    assert r["spoof_header"] is None            # S != V -> echo, not real victim data


# ── FP-safety 3: endpoint identity-agnostic (O ~ V) -> no differential -> NOT conf

def _public_server(cookie, spoof):
    # everyone sees the SAME body regardless of identity or header
    return '{"service": "status", "ok": true, "version": "1.4.2", "region": "us"}'


def test_not_confirmed_when_endpoint_is_identity_agnostic():
    send = _spoof_send_fn(_public_server)
    r = iv.impact_check(
        {"vuln_class": "idor", "url": "https://h.t/api/status"},
        theory=None,
        identities=[_idty("alice", "own"), _idty("victim", "oth", user_id="4242")],
        scope_gate=_Gate(), send_fn=send)
    assert r["ran"] is True
    assert r["spoof_header"] is None            # O ~ V -> nothing to prove


# ── FP-safety 4: spoofed request denied (401/403) -> NOT confirmed

def _denying_server(cookie, spoof):
    # modeled via a non-2xx: the send_fn used here returns status directly
    pass


def test_not_confirmed_when_spoof_denied():
    def send(method, url, headers, body):
        h = dict(headers or {})
        has_spoof = any(k in h for k in iv.TRUSTED_IDENTITY_HEADERS)
        if has_spoof:
            return {"status": 403, "headers": {}, "body": '{"error":"forbidden"}'}
        cookie = h.get("Cookie", "")
        if cookie == "sid=own":
            return {"status": 200, "headers": {}, "body": '{"id":1,"email":"owner@corp.tld"}'}
        if cookie == "sid=oth":
            return {"status": 200, "headers": {}, "body": '{"id":4242,"email":"victim@corp.tld"}'}
        return {"status": 401, "headers": {}, "body": '{"error":"unauthorized"}'}
    r = iv.impact_check(
        {"vuln_class": "bola", "url": "https://h.t/api/me"},
        theory=None,
        identities=[_idty("alice", "own"), _idty("victim", "oth", user_id="4242")],
        scope_gate=_Gate(), send_fn=send)
    assert r["ran"] is True
    assert r["spoof_header"] is None


# ── degradation: single identity (no victim) -> arm cannot form the 3-way -> None

def test_degrades_cleanly_without_victim_identity():
    send = _spoof_send_fn(_trusting_server)
    r = iv.impact_check(
        {"vuln_class": "idor", "url": "https://h.t/api/me"},
        theory=None, identities=[_idty("alice", "own")],
        scope_gate=_Gate(), send_fn=send)
    assert r["ran"] is True
    assert r["spoof_header"] is None            # no victim -> no spoof arm


# ── degradation: victim identity has no derivable id -> None

def test_degrades_cleanly_without_victim_id():
    send = _spoof_send_fn(_trusting_server)
    r = iv.impact_check(
        {"vuln_class": "idor", "url": "https://h.t/api/me"},
        theory=None,
        identities=[_idty("alice", "own"), _idty("victim", "oth")],  # no user_id
        scope_gate=_Gate(), send_fn=send)
    assert r["ran"] is True
    assert r["spoof_header"] is None


# ── header-value sourcing: prefers explicit id fields, falls back to name ──────

def test_victim_id_prefers_explicit_id_then_name():
    assert iv._victim_id({"user_id": "7", "name": "bob"}) == "7"
    assert iv._victim_id({"uid": "u-9", "name": "bob"}) == "u-9"
    assert iv._victim_id({"email": "b@c.tld", "name": "bob"}) == "b@c.tld"
    assert iv._victim_id({"name": "bob"}) == "bob"
    assert iv._victim_id({}) == ""


# ── read-only: impact_check sends only read-only verbs, never a mutating one ───
# (GET from the spoof/replay arms; the method/version-confusion arm may also fire
# a read-only HEAD wire swap — both are non-mutating, which is the real invariant.)

def test_spoof_arm_sends_no_mutating_traffic():
    send = _spoof_send_fn(_trusting_server)
    iv.impact_check(
        {"vuln_class": "idor", "url": "https://h.t/api/me"},
        theory=None,
        identities=[_idty("alice", "own"), _idty("victim", "oth", user_id="4242")],
        scope_gate=_Gate(), send_fn=send)
    assert all(m in ("GET", "HEAD") for (m, _u, _h) in send.calls)
