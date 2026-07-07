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
    c = _ctx()
    dirty = "cookie sid=abc leaked, token Bearer XYZ here"
    clean = S.scrub(dirty, c)
    assert "abc" not in clean and "XYZ" not in clean
    assert "<redacted>" in clean
    assert S.scrub("nothing", None) == "nothing"
