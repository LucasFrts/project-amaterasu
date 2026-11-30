"""VAmPI AuthContext provisioning (all HTTP injected/faked) — the JWT-bearer analog
of test_juiceshop_auth. Seeds real cross-account sessions so auth_hunt engages on
the API-authz surface (bola / unauthorized-password-change)."""
import pytest

from amaterasu.eval import vampi_auth as va
from amaterasu.agent import session as session_mod


def _login_faker(with_token=True):
    def fake_post(url, payload):
        if url.endswith("/users/v1/login"):
            body = {"message": "Successfully logged in.", "status": "success"}
            if with_token:
                body["auth_token"] = "T-" + payload.get("username", "")
            return body
        return {"message": "Successfully registered.", "status": "success"}  # register
    return fake_post


def test_register_and_login_returns_token():
    calls = []
    def fake_post(url, payload):
        calls.append(url)
        return _login_faker()(url, payload)
    tok = va.register_and_login("http://localhost:5000", "eval_a", "pw",
                                "eval_a@eval.test", http_post=fake_post)
    assert tok == "T-eval_a"
    assert any(u.endswith("/users/v1/register") for u in calls)   # registered
    assert any(u.endswith("/users/v1/login") for u in calls)      # logged in


def test_register_failure_is_tolerated_login_still_gates():
    # A pre-existing user (DB persisted across a soft reset) makes register raise;
    # login must still be attempted and its token returned.
    def fake_post(url, payload):
        if url.endswith("/users/v1/register"):
            raise RuntimeError("400 user exists")
        return _login_faker()(url, payload)
    tok = va.register_and_login("http://localhost:5000", "eval_a", "pw",
                                "eval_a@eval.test", http_post=fake_post)
    assert tok == "T-eval_a"


def test_login_without_token_raises():
    def fake_post(url, payload):
        return _login_faker(with_token=False)(url, payload)
    with pytest.raises(RuntimeError):
        va.register_and_login("http://localhost:5000", "eval_a", "pw",
                              "eval_a@eval.test", http_post=fake_post)


def test_build_context_shape():
    ctx = va.build_context("u1", "http://localhost:5000", "JWT")
    assert {k: ctx[k] for k in ("name", "origin_apex", "probe_url", "cookies", "headers")} == {
        "name": "u1", "origin_apex": "localhost",
        "probe_url": "http://localhost:5000/me",
        "cookies": {},                                   # VAmPI is bearer-only, no cookie
        "headers": {"Authorization": "Bearer JWT"}}


def test_seed_contexts_writes_two_sessions(tmp_path):
    names = va.seed_contexts(
        tmp_path, "http://localhost:5000",
        [("eval-user-a", "eval_a", "pw", "eval_a@eval.test"),
         ("eval-user-b", "eval_b", "pw", "eval_b@eval.test")],
        http_post=_login_faker())
    assert names == ["eval-user-a", "eval-user-b"]
    assert set(session_mod.list_sessions(tmp_path)) == {"eval-user-a", "eval-user-b"}
    ctx = session_mod.load(tmp_path, "eval-user-a")
    assert ctx["headers"]["Authorization"] == "Bearer T-eval_a"
    assert ctx["origin_apex"] == "localhost"


def test_non_loopback_base_is_refused_before_any_request(tmp_path):
    calls = []
    def fake_post(url, payload):
        calls.append(url)
        return _login_faker()(url, payload)
    for bad in ("http://10.0.0.5:5000", "https://vampi.example.com", "http://8.8.8.8"):
        with pytest.raises(ValueError):
            va.seed_contexts(tmp_path, bad, [("u", "eval_a", "pw", "eval_a@eval.test")],
                             http_post=fake_post)
    assert calls == []                                   # no credentialed request ever sent
    assert session_mod.list_sessions(tmp_path) == []


def test_loopback_variants_are_accepted(tmp_path):
    for good in ("http://127.0.0.1:5000", "http://[::1]:5000", "http://localhost:5000"):
        names = va.seed_contexts(tmp_path, good,
                                 [("u", "eval_a", "pw", "eval_a@eval.test")],
                                 http_post=_login_faker(), save_fn=lambda d, c: None)
        assert names == ["u"]


def test_incomplete_seed_raises(tmp_path):
    # One user's login carries no token -> fail-loud: a partial auth context set must
    # never run (mirrors juiceshop_auth's all-or-nothing contract).
    def fake_post(url, payload):
        if url.endswith("/users/v1/login") and payload.get("username") == "eval_b":
            return {"status": "success"}                 # no auth_token
        return _login_faker()(url, payload)
    with pytest.raises(RuntimeError):
        va.seed_contexts(
            tmp_path, "http://localhost:5000",
            [("eval-user-a", "eval_a", "pw", "eval_a@eval.test"),
             ("eval-user-b", "eval_b", "pw", "eval_b@eval.test")],
            http_post=fake_post)


def test_login_spec_names_a_live_marker_present_in_every_seeded_user():
    """With a `live_marker` set, session_probe uses it as the SOLE liveness test and
    never falls back to the "200 and no login word" heuristic. The marker must be a
    substring of every seeded user's email (what /me echoes for an authed request)."""
    marker = (va.VAMPI_LOGIN.get("live_marker") or "").strip()
    assert marker, "the VAmPI login spec must name a live_marker"
    for _name, _username, _pw, email in va.VAMPI_USERS:
        assert marker in email, f"{marker!r} is not part of {email!r}"


def test_seeded_context_carries_the_live_marker(tmp_path):
    """The marker must survive the login -> AuthContext build, not just sit in the spec."""
    names = va.seed_contexts(
        tmp_path, "http://localhost:5000",
        [("eval-user-a", "eval_a", "pw", "eval_a@eval.test"),
         ("eval-user-b", "eval_b", "pw", "eval_b@eval.test")],
        http_post=_login_faker())
    marker = (va.VAMPI_LOGIN.get("live_marker") or "").strip()
    for n in names:
        ctx = session_mod.load(tmp_path, n) or {}
        assert (ctx.get("live_marker") or "").strip() == marker, f"{n} lost the live_marker"
