import pytest
from pathlib import Path
from amaterasu.agent import session as S


def _ctx():
    return {"name": "userA", "origin_apex": "stripchat.com",
            "cookies": {"sid": "abc", "csrf": "t0k"},
            "headers": {"Authorization": "Bearer XYZ"},
            "created_at": "2026-07-07T00:00:00Z", "note": "manual"}


def test_save_load_list_roundtrip(tmp_path):
    d = tmp_path / "stripchat.com"
    p = S.save(d, _ctx())
    assert p == d / "sessions" / "userA.json"
    assert S.load(d, "userA")["cookies"]["sid"] == "abc"
    assert S.list_sessions(d) == ["userA"]
    assert S.load(d, "missing") is None


def test_cookie_header_and_header_args():
    c = _ctx()
    assert S.cookie_header(c) == "sid=abc; csrf=t0k"
    args = S.header_args(c)
    assert args[0] == "Cookie: sid=abc; csrf=t0k"
    assert "Authorization: Bearer XYZ" in args
    assert S.header_args({"cookies": {}, "headers": {}}) == []


def test_auth_applies_scope():
    c = _ctx()
    assert S.auth_applies(c, "https://go.stripchat.com/")   # subdomain
    assert S.auth_applies(c, "https://stripchat.com/")      # apex
    assert not S.auth_applies(c, "https://evil.com/")       # other apex
    assert not S.auth_applies(c, "https://notstripchat.com/")  # suffix trap


def test_scrub_redacts_values():
    c = {"cookies": {"sid": "abc12345sess", "csrf": "t0k3n9value"},
         "headers": {"Authorization": "Bearer XYZlongsecret"}}
    dirty = "cookie sid=abc12345sess leaked, token Bearer XYZlongsecret here"
    clean = S.scrub(dirty, c)
    assert "abc12345sess" not in clean and "XYZlongsecret" not in clean
    assert "<redacted>" in clean
    assert S.scrub("nothing", None) == "nothing"


def test_scrub_ignores_short_values_and_never_corrupts_json():
    """A session cookie can carry a tiny non-secret value (localeDomain=en,
    flags=1). Naive substring redaction of 'en'/'1' rewrites structural JSON
    tokens ('parent', 'Agent', every digit) and corrupts the event line. Scrub
    must leave a serialized event parseable."""
    import json
    ctx = {"cookies": {"localeDomain": "en", "sessionRemember": "1",
                       "abtest": "A_21"}, "headers": {}}
    line = json.dumps({"id": "e1", "parent": None, "type": "tool_call",
                       "detail": {"cost_usd": 0.19, "cmd": "curl -H User-Agent: x",
                                  "n": 1}})
    clean = S.scrub(line, ctx)
    json.loads(clean)  # must still parse — no structural corruption
    # the tiny non-secret values are not treated as secrets
    assert "<redacted>" not in clean


# ── the logged-out heuristic must not fire on an identity field (2026-11-04) ──

_JUICE_WHOAMI = ('{"user":{"id":22,"email":"eval-user-a@juice.sh",'
                 '"lastLoginIp":"0.0.0.0","profileImage":"/assets/x.svg"}}')


def test_logged_out_heuristic_ignores_a_login_word_inside_an_identifier():
    """`_looks_logged_out` substring-matched "login" anywhere in the body, so
    `lastLoginIp` -- a field Juice Shop's `/rest/user/whoami` returns ONLY when
    the request was authenticated -- read as logged out. The very field that
    proves the session is live was what declared it dead.

    Measured consequence: every eval run reported
    `auth_hunt_skipped {"registered": 2, "live": 0}` and the whole
    authenticated surface (IDOR / BAC / privesc / authed XSS) went untested,
    while a raw probe of the same context returned the authenticated user.
    `broken-access-control` scored 2/9 on a benchmark whose BAC challenges
    require two live identities by definition.
    """
    from amaterasu.agent.session import _looks_logged_out

    assert _looks_logged_out(_JUICE_WHOAMI) is False


@pytest.mark.parametrize("body", [
    '{"lastLoginIp":"1.2.3.4"}',
    '{"loginCount":7}',
    '{"last_login_at":"2026-01-01"}',
    '{"isLoggedIn":true}',
    '{"user":{"logins":3}}',
])
def test_authenticated_identity_fields_do_not_read_as_logged_out(body):
    from amaterasu.agent.session import _looks_logged_out

    assert _looks_logged_out(body) is False, f"{body} read as logged out"


@pytest.mark.parametrize("body", [
    '<button>Login</button>',
    '<a href="/login">Sign in</a>',
    'please log in to continue',
    '{"error":"authenticate first"}',
    '<form action="/login" method="post">',
])
def test_a_real_logged_out_body_still_reads_as_logged_out(body):
    from amaterasu.agent.session import _looks_logged_out

    assert _looks_logged_out(body) is True, f"{body} did NOT read as logged out"


def test_session_probe_accepts_the_authenticated_whoami_without_a_marker():
    """End-to-end on the shape the eval actually produces: status 200, no
    `live_marker` set, body carrying the authenticated identity."""
    from amaterasu.agent.session import session_probe

    ctx = {"probe_url": "http://localhost:3003/rest/user/whoami",
           "cookies": {"token": "t"}, "headers": {}, "live_marker": ""}
    assert session_probe(ctx, lambda url, ha: (200, _JUICE_WHOAMI)) is True
