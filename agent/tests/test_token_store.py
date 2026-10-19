"""Per-run reusable session-token store (hunt token-economy #2, isolated half).

On the 2026-10-17 run ~18% of hunt shells were re-login/token curls — every hunt
re-authenticated from scratch (13x the same reset-password POST) because nothing
persisted a token across hunts. This store caches a login result keyed by
(host, identity) so a later hunt reuses it instead of re-logging-in. Pure +
file-backed, no network; the dispatch wiring (injecting it into the hunt body) is
a separate change. Records are AuthContext-shaped (cookies/headers) so the existing
header_args()/session injection path consumes them unchanged.
"""
from amaterasu.agent import session as S


def _rec():
    return {"cookies": {"sid": "abc"}, "headers": {"Authorization": "Bearer XYZ"}}


def test_put_get_roundtrip_and_authcontext_shape(tmp_path):
    d = tmp_path / "x.com"
    S.put_token(d, "api.x.com", "userA", _rec())
    got = S.get_token(d, "api.x.com", "userA")
    assert got["cookies"]["sid"] == "abc"
    assert "ts" in got                                   # stamped on put
    assert "Cookie: sid=abc" in S.header_args(got)       # reuses the injection path
    assert "Authorization: Bearer XYZ" in S.header_args(got)


def test_get_missing_returns_none(tmp_path):
    assert S.get_token(tmp_path / "x.com", "api.x.com", "userA") is None


def test_invalidate(tmp_path):
    d = tmp_path / "x.com"
    S.put_token(d, "h", "i", _rec())
    S.invalidate_token(d, "h", "i")
    assert S.get_token(d, "h", "i") is None
    # invalidating an absent key is a no-op, never raises
    S.invalidate_token(d, "h", "i")


def test_key_isolation_by_host_and_identity(tmp_path):
    d = tmp_path / "x.com"
    S.put_token(d, "h1", "i", _rec())
    assert S.get_token(d, "h1", "i") is not None
    assert S.get_token(d, "h2", "i") is None             # different host
    assert S.get_token(d, "h1", "j") is None             # different identity


def test_staleness_gate(tmp_path):
    d = tmp_path / "x.com"
    S.put_token(d, "h", "i", _rec(), now=1000.0)
    assert S.get_token(d, "h", "i", max_age_s=3600, now=1010.0) is not None
    assert S.get_token(d, "h", "i", max_age_s=3600, now=5000.0) is None   # stale
    assert S.get_token(d, "h", "i", now=5000.0) is not None               # no gate -> returned


def test_token_is_fresh_pure():
    assert S.token_is_fresh({"ts": 1000.0}, 100, now=1050.0) is True
    assert S.token_is_fresh({"ts": 1000.0}, 100, now=1200.0) is False
    assert S.token_is_fresh({}, 100, now=1050.0) is False                 # no ts -> not fresh


def test_corrupt_or_missing_store_reads_empty(tmp_path):
    d = tmp_path / "x.com"
    p = S.token_store_path(d)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("{not valid json", encoding="utf-8")
    assert S.load_tokens(d) == {}
    assert S.get_token(d, "h", "i") is None


def test_host_is_normalized(tmp_path):
    d = tmp_path / "x.com"
    S.put_token(d, "https://API.x.com/path", "userA", _rec())
    assert S.get_token(d, "api.x.com", "userA") is not None   # scheme/case/path stripped
