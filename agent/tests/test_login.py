"""Tier-1 session seeder (agent/login.py) — fully offline: send/save/gate are injected."""
import json

from amaterasu.agent import login as L
from amaterasu.agent import credentials as C
from amaterasu.agent import session as session_mod
from amaterasu.agent.scope_gate import ScopeGate

DESC = {
    "method": "POST", "path": "/rest/user/login", "content": "json",
    "fields": {"username": "email", "password": "password"}, "extra": {"remember": False},
    "token": {"from": "json", "path": "authentication.token",
              "as_header": "Authorization: Bearer {token}", "as_cookie": "token"},
    "probe_path": "/rest/user/whoami", "live_marker": "email",
}
BASE = "http://localhost:3000"
USER_A = {"label": "userA", "username": "a@x.test", "password": "SECRET-PW-A"}
USER_B = {"label": "userB", "username": "b@x.test", "password": "SECRET-PW-B"}
GATE = ScopeGate(["localhost"], [])


class _Events:
    def __init__(self):
        self.events = []

    def emit(self, type, *, host=None, phase=None, detail=None, parent=None):
        self.events.append((type, detail or {}))


def _ok_send(tok_prefix="T"):
    def send(method, url, headers, body):
        email = json.loads(body)["email"]
        return {"status": 200, "headers": {"Set-Cookie": "sid=abc123; Path=/; HttpOnly"},
                "body": json.dumps({"authentication": {"token": f"{tok_prefix}-{email}"}})}
    return send


# ── build_login_request ──────────────────────────────────────────────────────

def test_build_request_json_maps_fields_and_extra():
    method, url, headers, body = L.build_login_request(DESC, BASE + "/", USER_A)
    assert method == "POST"
    assert url == BASE + "/rest/user/login"
    assert headers == {"Content-Type": "application/json"}
    assert json.loads(body) == {"email": "a@x.test", "password": "SECRET-PW-A", "remember": False}


def test_build_request_form_encoding():
    desc = {**DESC, "content": "form", "path": "login", "extra": {}}
    method, url, headers, body = L.build_login_request(desc, BASE, USER_A)
    assert url == BASE + "/login"
    assert headers["Content-Type"] == "application/x-www-form-urlencoded"
    assert "email=a%40x.test" in body and "password=SECRET-PW-A" in body


def test_build_request_rejects_unknown_content_and_missing_mapping():
    import pytest
    with pytest.raises(L.LoginError):
        L.build_login_request({**DESC, "content": "xml"}, BASE, USER_A)
    with pytest.raises(L.LoginError):
        L.build_login_request({**DESC, "fields": {"username": "email"}}, BASE, USER_A)


# ── extract_auth ─────────────────────────────────────────────────────────────

def test_extract_token_to_header_and_cookie_and_set_cookie_merge():
    resp = {"status": 200, "headers": {"set-cookie": "sid=abc123; Path=/, other=x; Max-Age=3"},
            "body": json.dumps({"authentication": {"token": "JWT1"}})}
    auth = L.extract_auth(DESC, resp)
    assert auth["headers"] == {"Authorization": "Bearer JWT1"}
    assert auth["cookies"] == {"sid": "abc123", "other": "x", "token": "JWT1"}


def test_extract_missing_token_raises():
    import pytest
    resp = {"status": 200, "headers": {}, "body": json.dumps({"authentication": {}})}
    with pytest.raises(L.LoginError):
        L.extract_auth(DESC, resp)


def test_extract_non_2xx_raises():
    import pytest
    with pytest.raises(L.LoginError):
        L.extract_auth(DESC, {"status": 401, "headers": {}, "body": "{}"})


def test_extract_no_token_block_uses_set_cookie_only():
    desc = {k: v for k, v in DESC.items() if k != "token"}
    auth = L.extract_auth(desc, {"status": 200, "headers": {"Set-Cookie": "sess=Z"}, "body": ""})
    assert auth == {"cookies": {"sess": "Z"}, "headers": {}}


# ── build_context ────────────────────────────────────────────────────────────

def test_build_context_shape_matches_session_consumers():
    auth = {"cookies": {"token": "JWT1"}, "headers": {"Authorization": "Bearer JWT1"}}
    ctx = L.build_context("userA", "localhost", DESC, BASE, auth)
    assert ctx["name"] == "userA" and ctx["origin_apex"] == "localhost"
    assert ctx["probe_url"] == BASE + "/rest/user/whoami"
    assert ctx["live_marker"] == "email"
    assert ctx["cookies"] == {"token": "JWT1"}
    assert ctx["headers"] == {"Authorization": "Bearer JWT1"}
    # Consumed by the existing auth_hunt / session helpers without modification.
    assert session_mod.probe_url(ctx) == BASE + "/rest/user/whoami"
    assert "Authorization: Bearer JWT1" in session_mod.header_args(ctx)


# ── seed_sessions ────────────────────────────────────────────────────────────

def test_seed_two_users_saves_two_contexts(tmp_path):
    saved = []
    names = L.seed_sessions(tmp_path, BASE, {"users": [USER_A, USER_B]}, DESC,
                            send_fn=_ok_send(), save_fn=lambda d, c: saved.append((d, c)),
                            origin_apex="localhost", gate=GATE)
    assert names == ["userA", "userB"]
    assert [c["name"] for _, c in saved] == ["userA", "userB"]
    assert all(d == tmp_path for d, _ in saved)
    assert saved[0][1]["headers"]["Authorization"] == "Bearer T-a@x.test"


def test_seed_writes_real_session_files(tmp_path):
    names = L.seed_sessions(tmp_path, BASE, {"users": [USER_A, USER_B]}, DESC,
                            send_fn=_ok_send(), save_fn=session_mod.save, gate=GATE)
    assert names == ["userA", "userB"]
    assert set(session_mod.list_sessions(tmp_path)) == {"userA", "userB"}


def test_out_of_scope_login_url_seeds_nothing_and_is_loud(tmp_path):
    gate = ScopeGate(["example.com"], [])
    ev = _Events()
    sent = []
    names = L.seed_sessions(tmp_path, "https://evil.test", {"users": [USER_A, USER_B]}, DESC,
                            send_fn=lambda *a: sent.append(a) or {}, save_fn=lambda d, c: None,
                            gate=gate, elog=ev)
    assert names == [] and sent == []           # refused before any request
    assert ev.events[0][0] == "session_seed_failed"


def test_in_scope_gate_allows_seeding(tmp_path):
    gate = ScopeGate(["localhost"], [])
    names = L.seed_sessions(tmp_path, BASE, {"users": [USER_A]}, DESC,
                            send_fn=_ok_send(), save_fn=lambda d, c: None, gate=gate)
    assert names == ["userA"]


def test_one_user_failing_does_not_block_the_other(tmp_path):
    def send(method, url, headers, body):
        if "a@x.test" in body:
            return {"status": 401, "headers": {}, "body": "{}"}
        return _ok_send()(method, url, headers, body)
    ev = _Events()
    names = L.seed_sessions(tmp_path, BASE, {"users": [USER_A, USER_B]}, DESC,
                            send_fn=send, save_fn=lambda d, c: None, elog=ev, gate=GATE)
    assert names == ["userB"]
    fails = [d for t, d in ev.events if t == "session_seed_failed"]
    assert fails and fails[0]["label"] == "userA"


def test_refused_or_raising_send_is_a_failure_not_an_abort(tmp_path):
    def send(method, url, headers, body):
        if "a@x.test" in body:
            raise ConnectionError("boom")
        return {"status": 0, "headers": {}, "body": "", "refused": "egress-leak"}
    ev = _Events()
    names = L.seed_sessions(tmp_path, BASE, {"users": [USER_A, USER_B]}, DESC,
                            send_fn=send, save_fn=lambda d, c: None, elog=ev, gate=GATE)
    assert names == []
    assert len([1 for t, _ in ev.events if t == "session_seed_failed"]) == 2


def test_no_descriptor_is_loud_and_seeds_nothing(tmp_path):
    ev = _Events()
    assert L.seed_sessions(tmp_path, BASE, {"users": [USER_A, USER_B]}, None,
                           send_fn=_ok_send(), save_fn=lambda d, c: None, elog=ev, gate=GATE) == []
    assert ev.events[0][0] == "session_seed_failed"


def test_secrets_never_appear_in_events_or_return_values(tmp_path):
    def send(method, url, headers, body):
        # Echo the password back in an error body and a refused reason: neither may leak.
        if "a@x.test" in body:
            return {"status": 500, "headers": {}, "body": "SECRET-PW-A boom"}
        return {"status": 0, "headers": {}, "body": "", "refused": "send-error:SECRET-PW-B"}
    ev = _Events()
    names = L.seed_sessions(tmp_path, BASE, {"users": [USER_A, USER_B]}, DESC,
                            send_fn=send, save_fn=lambda d, c: None, elog=ev, gate=GATE)
    blob = json.dumps(ev.events) + json.dumps(names)
    assert "SECRET-PW" not in blob
    assert "Bearer" not in blob


def test_timeout_is_a_bounded_failure(tmp_path):
    import threading
    gate_evt = threading.Event()
    def slow(method, url, headers, body):
        gate_evt.wait(5)
        return _ok_send()(method, url, headers, body)
    ev = _Events()
    names = L.seed_sessions(tmp_path, BASE, {"users": [USER_A]}, DESC, send_fn=slow,
                            save_fn=lambda d, c: None, elog=ev, timeout=0.05, gate=GATE)
    gate_evt.set()
    assert names == []
    assert "timed out" in ev.events[0][1]["reason"]


def test_user_label_is_sanitized_for_filename(tmp_path):
    names = L.seed_sessions(tmp_path, BASE,
                            {"users": [{"label": "../evil name", "username": "a@x.test",
                                        "password": "p"},
                                       {"label": "", "username": "b@x.test", "password": "p"}]},
                            DESC, send_fn=_ok_send(), save_fn=lambda d, c: None, gate=GATE)
    assert names[0] == "evil_name"
    assert names[1] == "seeded-user-1"


def test_load_descriptor_file(tmp_path):
    p = tmp_path / "desc.json"
    p.write_text(json.dumps(DESC), encoding="utf-8")
    assert L.load_descriptor_file(p) == DESC


# ── credentials: login block ─────────────────────────────────────────────────

def test_credentials_login_descriptor_present_and_absent():
    store = {"users": [USER_A, USER_B], "login": DESC}
    assert C.login_descriptor(store) == DESC
    assert C.login_descriptor({"users": [USER_A, USER_B]}) is None
    assert C.login_descriptor({"users": [USER_A], "login": {}}) is None


def test_credentials_normalize_preserves_login_and_validate_unchanged():
    store = {"users": [USER_A, USER_B], "login": DESC}
    assert C.normalize(store)["login"] == DESC
    assert "login" not in C.normalize({"users": [USER_A]})
    assert C.validate(store) == []
    assert C.validate({"users": [USER_A], "login": DESC}) != []


def test_colliding_labels_get_distinct_session_files(tmp_path):
    # Two users whose labels sanitize to the same filename must both persist.
    users = [{"label": "admin", "username": "a@x.test", "password": "p"},
             {"label": "admin", "username": "b@x.test", "password": "p"}]
    names = L.seed_sessions(tmp_path, BASE, {"users": users}, DESC,
                            send_fn=_ok_send(), save_fn=session_mod.save, gate=GATE)
    assert len(names) == 2 and len(set(names)) == 2
    assert names == ["admin", "admin-1"]
    assert set(session_mod.list_sessions(tmp_path)) == {"admin", "admin-1"}
    assert session_mod.load(tmp_path, "admin")["headers"]["Authorization"] == "Bearer T-a@x.test"
    assert session_mod.load(tmp_path, "admin-1")["headers"]["Authorization"] == "Bearer T-b@x.test"


def test_colliding_label_suffix_respects_64_char_cap(tmp_path):
    long = "x" * 80
    users = [{"label": long, "username": "a@x.test", "password": "p"},
             {"label": long, "username": "b@x.test", "password": "p"}]
    names = L.seed_sessions(tmp_path, BASE, {"users": users}, DESC,
                            send_fn=_ok_send(), save_fn=lambda d, c: None, gate=GATE)
    assert len(set(names)) == 2
    assert all(len(n) <= 64 for n in names)
    assert names[1].endswith("-1")


def test_gate_none_denies_and_sends_nothing(tmp_path):
    # gate=None must fail closed: no scope check is skipped, no request is made.
    ev = _Events()
    sent = []
    names = L.seed_sessions(tmp_path, BASE, {"users": [USER_A, USER_B]}, DESC,
                            send_fn=lambda *a: sent.append(a) or {}, save_fn=lambda d, c: None,
                            gate=None, elog=ev)
    assert names == [] and sent == []
    assert ev.events[0][0] == "session_seed_failed"


def test_gate_is_required_keyword(tmp_path):
    import pytest
    with pytest.raises(TypeError):
        L.seed_sessions(tmp_path, BASE, {"users": [USER_A]}, DESC,
                        send_fn=_ok_send(), save_fn=lambda d, c: None)


def test_docs_example_credentials_parse_through_real_login_path():
    """docs/credentials.example.json is the operator template. It must stay valid
    through the same normalize -> login_descriptor -> build_login_request ->
    extract_auth path the seeder uses, so the documented recipe cannot drift."""
    import json as _json
    from pathlib import Path as _Path
    from amaterasu.agent import credentials as cred_mod
    example = _Path(__file__).resolve().parents[2] / "docs" / "credentials.example.json"
    store = cred_mod.normalize(_json.loads(example.read_text(encoding="utf-8")))
    desc = cred_mod.login_descriptor(store)
    assert desc is not None
    method, url, headers, body = L.build_login_request(
        desc, "https://api.example.test", store["users"][0])
    assert method == "POST" and url == "https://api.example.test/api/auth/login"
    assert _json.loads(body)["email"] == store["users"][0]["username"]
    auth = L.extract_auth(desc, {
        "status": 200, "headers": {},
        "body": _json.dumps({"data": {"accessToken": "TOK"}})})
    assert auth["headers"] == {"Authorization": "Bearer TOK"}
    assert auth["cookies"] == {}
