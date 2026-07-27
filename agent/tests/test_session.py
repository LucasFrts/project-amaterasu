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
