"""Spec 1 Task 1 — Juice Shop AuthContext provisioning (all HTTP injected/faked)."""
import pytest

from amaterasu.eval import juiceshop_auth as ja
from amaterasu.agent import session as session_mod


def _login_faker(token_by_email=True):
    def fake_post(url, payload):
        if url.endswith("/rest/user/login"):
            tok = "T-" + payload.get("email", "") if token_by_email else "T"
            return {"authentication": {"token": tok, "bearer": "x", "umail": payload.get("email")}}
        return {"status": "success", "data": {"id": 1}}   # register
    return fake_post


def test_register_and_login_returns_token():
    calls = []
    def fake_post(url, payload):
        calls.append(url)
        return _login_faker()(url, payload)
    tok = ja.register_and_login("http://localhost:3000", "a@juice.sh", "pw", http_post=fake_post)
    assert tok == "T-a@juice.sh"
    assert any(u.endswith("/api/Users") for u in calls)      # registered
    assert any(u.endswith("/rest/user/login") for u in calls)  # logged in


def test_register_failure_is_tolerated_login_still_gates():
    # A pre-existing user (persisted DB across soft resets) makes register raise;
    # login must still be attempted and its token returned.
    def fake_post(url, payload):
        if url.endswith("/api/Users"):
            raise RuntimeError("400 user exists")
        return _login_faker()(url, payload)
    tok = ja.register_and_login("http://localhost:3000", "a@juice.sh", "pw", http_post=fake_post)
    assert tok == "T-a@juice.sh"


def test_login_without_token_raises():
    def fake_post(url, payload):
        return {"authentication": {}} if url.endswith("/rest/user/login") else {}
    with pytest.raises(RuntimeError):
        ja.register_and_login("http://localhost:3000", "a@juice.sh", "pw", http_post=fake_post)


def test_build_context_shape():
    ctx = ja.build_context("u1", "http://localhost:3000", "JWT")
    assert {k: ctx[k] for k in ("name", "origin_apex", "probe_url", "cookies", "headers")} == {
        "name": "u1", "origin_apex": "localhost",
        "probe_url": "http://localhost:3000/rest/user/whoami",
        "cookies": {"token": "JWT"},
        "headers": {"Authorization": "Bearer JWT"}}


def test_seed_contexts_writes_two_sessions(tmp_path):
    names = ja.seed_contexts(
        tmp_path, "http://localhost:3000",
        [("eval-user-a", "a@juice.sh", "pw"), ("eval-user-b", "b@juice.sh", "pw")],
        http_post=_login_faker())
    assert names == ["eval-user-a", "eval-user-b"]
    assert set(session_mod.list_sessions(tmp_path)) == {"eval-user-a", "eval-user-b"}
    ctx = session_mod.load(tmp_path, "eval-user-a")
    assert ctx["headers"]["Authorization"] == "Bearer T-a@juice.sh"
    assert ctx["origin_apex"] == "localhost"


def test_non_loopback_base_is_refused_before_any_request(tmp_path):
    calls = []
    def fake_post(url, payload):
        calls.append(url)
        return _login_faker()(url, payload)
    for bad in ("http://10.0.0.5:3000", "https://juice.example.com", "http://8.8.8.8"):
        with pytest.raises(ValueError):
            ja.seed_contexts(tmp_path, bad, [("u", "a@juice.sh", "pw")], http_post=fake_post)
    assert calls == []                                  # no credentialed request ever sent
    assert session_mod.list_sessions(tmp_path) == []


def test_loopback_variants_are_accepted(tmp_path):
    for good in ("http://127.0.0.1:3000", "http://[::1]:3000", "http://localhost:3000"):
        names = ja.seed_contexts(tmp_path, good, [("u", "a@juice.sh", "pw")],
                                 http_post=_login_faker(), save_fn=lambda d, c: None)
        assert names == ["u"]


def test_login_spec_names_a_live_marker_so_the_probe_needs_no_heuristic():
    """Without a `live_marker` the session doctor falls back to "200 and no login
    word in the body" -- a heuristic whose own docstring calls itself wrong for an
    SPA. The eval has no reason to depend on it: it registers its own users, so it
    knows a substring that appears in `/rest/user/whoami` only when the request
    carried THOSE credentials.

    Belt to the braces of the `_looks_logged_out` word-boundary fix: with a marker
    set, `session_probe` never consults the heuristic at all."""
    from amaterasu.eval.run_eval import _EVAL_USERS

    marker = (ja.JUICE_SHOP_LOGIN.get("live_marker") or "").strip()
    assert marker, "the eval's login spec must name a live_marker"
    for _name, email, _pw in _EVAL_USERS:
        assert marker in email, f"{marker!r} is not part of {email!r}"


def test_seeded_context_carries_the_live_marker(tmp_path):
    """The marker must survive the login -> AuthContext build, not just sit in the
    spec dict."""
    names = ja.seed_contexts(
        tmp_path, "http://localhost:3000",
        [("eval-user-a", "a@juice.sh", "pw"), ("eval-user-b", "b@juice.sh", "pw")],
        http_post=_login_faker())
    marker = (ja.JUICE_SHOP_LOGIN.get("live_marker") or "").strip()
    for n in names:
        ctx = session_mod.load(tmp_path, n) or {}
        assert (ctx.get("live_marker") or "").strip() == marker, f"{n} lost the live_marker"
