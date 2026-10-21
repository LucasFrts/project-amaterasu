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
