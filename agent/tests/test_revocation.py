"""Tests for the deterministic broken-session-revocation oracle
(`agent/revocation.py`): capture a valid token -> logout -> replay the SAME
authed request with the SAME now-stale token. Still authenticated AFTER logout =
CONFIRMED broken revocation. FP-safe: a token that correctly 401s after logout is
NOT confirmed, and a pre-logout request that was never authenticated can't be
tested. No network — the egress send_fn is a programmable fake."""
from __future__ import annotations

import json
from pathlib import Path

from amaterasu.agent import revocation as rev
from amaterasu.agent import session as session_mod


class _Gate:
    """Permissive scope gate."""
    def allows(self, url):
        return True


class _DenyLogout:
    """In-scope for everything EXCEPT a logout path (to test scope filtering)."""
    def allows(self, url):
        return "logout" not in str(url)


# --- a programmable session server ------------------------------------------

class FakeServer:
    """Models a server-side session store: a token authenticates until logout,
    unless `broken=True` (the bug — logout never revokes the token)."""

    def __init__(self, *, authed_url, logout_url, token_value, broken=False,
                 whoami_body=None):
        self.authed_url = authed_url
        self.logout_url = logout_url
        self.token_value = token_value
        self.broken = broken
        self.revoked = False
        self.whoami_body = whoami_body or json.dumps(
            {"username": "alice", "email": "alice@example.com", "id": "usr-abc12345"})
        self.calls = []

    def _has_token(self, headers):
        return self.token_value in str((headers or {}).get("Cookie", ""))

    def send(self, method, url, headers, body):
        self.calls.append((method, url))
        if url == self.logout_url:
            if self._has_token(headers) and not self.broken:
                self.revoked = True
            return {"status": 200, "headers": {}, "body": "you are now logged out"}
        if url == self.authed_url:
            if self._has_token(headers) and not self.revoked:
                return {"status": 200,
                        "headers": {"Content-Type": "application/json"},
                        "body": self.whoami_body}
            return {"status": 401, "headers": {},
                    "body": json.dumps({"error": "Unauthorized, please login"})}
        return {"status": 404, "headers": {}, "body": "not found"}


_APEX = "example.com"
_AUTHED = f"https://{_APEX}/api/me"
_LOGOUT = f"https://{_APEX}/api/auth/logout"
_TOKEN = "SECRETabc123def456ghi"


def _ctx(**over):
    ctx = {"name": "alice", "origin_apex": _APEX,
           "cookies": {"session": _TOKEN}}
    ctx.update(over)
    return ctx


def _inst(url, method="GET"):
    return {"method": method, "url": url, "headers": {}, "body": None}


# --- check_revocation: the core verdict -------------------------------------

def test_broken_revocation_is_confirmed_strong():
    srv = FakeServer(authed_url=_AUTHED, logout_url=_LOGOUT, token_value=_TOKEN,
                     broken=True, whoami_body='{"email":"alice@example.com"}')
    res = rev.check_revocation(
        authed_instance=_inst(_AUTHED), logout_instance=_inst(_LOGOUT, "POST"),
        identity=_ctx(), scope_gate=_Gate(), send_fn=srv.send,
        live_marker="alice@example.com")
    assert res["ran"] is True
    assert res["confirmed"] is True
    assert res["confidence"] == "strong"
    assert res["pre_status"] == 200 and res["post_status"] == 200
    assert res["logout_status"] == 200
    assert srv.calls.count(("GET", _AUTHED)) == 2  # pre AND post replays happened


def test_correctly_revoked_is_not_confirmed():
    srv = FakeServer(authed_url=_AUTHED, logout_url=_LOGOUT, token_value=_TOKEN,
                     broken=False, whoami_body='{"email":"alice@example.com"}')
    res = rev.check_revocation(
        authed_instance=_inst(_AUTHED), logout_instance=_inst(_LOGOUT, "POST"),
        identity=_ctx(), scope_gate=_Gate(), send_fn=srv.send,
        live_marker="alice@example.com")
    assert res["ran"] is True
    assert res["confirmed"] is False
    assert res["post_status"] == 401
    assert "revoked" in res["reason"]


def test_pre_logout_not_authenticated_cannot_test():
    # A dead token: the pre-logout authed request already 401s, so the session
    # was never authenticated and the revocation claim can't be established.
    srv = FakeServer(authed_url=_AUTHED, logout_url=_LOGOUT, token_value="OTHER",
                     broken=True)
    res = rev.check_revocation(
        authed_instance=_inst(_AUTHED), logout_instance=_inst(_LOGOUT, "POST"),
        identity=_ctx(), scope_gate=_Gate(), send_fn=srv.send,
        live_marker="alice@example.com")
    assert res["ran"] is False
    assert res["confirmed"] is False
    assert "pre" in res["reason"]
    # FP-safety: we never even sent the logout once the precondition failed.
    assert ("POST", _LOGOUT) not in srv.calls


def test_logout_not_executed_cannot_test():
    # Logout endpoint 404s -> we did not actually log out -> inconclusive, never a
    # false confirm just because the (still-valid) token still works afterwards.
    srv = FakeServer(authed_url=_AUTHED, logout_url="https://example.com/nope",
                     token_value=_TOKEN, broken=True,
                     whoami_body='{"email":"alice@example.com"}')
    res = rev.check_revocation(
        authed_instance=_inst(_AUTHED),
        logout_instance=_inst("https://example.com/api/auth/logout", "POST"),
        identity=_ctx(), scope_gate=_Gate(), send_fn=srv.send,
        live_marker="alice@example.com")
    assert res["ran"] is False
    assert res["confirmed"] is False
    assert "logout" in res["reason"]


def test_owner_token_mode_without_marker():
    # No live_marker: authentication is proven by an owner-unique id from the
    # request URL reflected in the body (diff.owner_tokens).
    url = f"https://{_APEX}/api/users/usr-abc12345"
    body = json.dumps({"id": "usr-abc12345", "role": "user"})
    srv = FakeServer(authed_url=url, logout_url=_LOGOUT, token_value=_TOKEN,
                     broken=True, whoami_body=body)
    res = rev.check_revocation(
        authed_instance=_inst(url), logout_instance=_inst(_LOGOUT, "POST"),
        identity=_ctx(), scope_gate=_Gate(), send_fn=srv.send)
    assert res["ran"] is True and res["confirmed"] is True


def test_fallback_login_wall_mode():
    # No marker, no owner token in the URL: fall back to "200 and no login wall".
    # (`/home` has no id-ish path segment, so diff.owner_tokens is empty.)
    url = f"https://{_APEX}/home"
    srv = FakeServer(authed_url=url, logout_url=_LOGOUT, token_value=_TOKEN,
                     broken=True, whoami_body="<h1>Welcome back</h1>")
    res = rev.check_revocation(
        authed_instance=_inst(url), logout_instance=_inst(_LOGOUT, "POST"),
        identity=_ctx(), scope_gate=_Gate(), send_fn=srv.send)
    assert res["ran"] is True and res["confirmed"] is True


def test_body_divergence_guard_blocks_false_confirm():
    # Post-logout returns 200 with the marker present BUT a wholly different body
    # (sim below threshold) -> conservative NOT-confirmed (FP guard).
    calls = {"n": 0}

    def send(method, url, headers, body):
        if "logout" in url:
            return {"status": 200, "headers": {}, "body": "ok"}
        calls["n"] += 1
        if calls["n"] == 1:  # pre-logout: a rich authenticated profile
            return {"status": 200, "headers": {},
                    "body": json.dumps({"email": "alice@example.com",
                                        "orders": [1, 2, 3], "balance": 4210,
                                        "address": "1 Main St", "plan": "pro"})}
        # post-logout: marker present but an otherwise empty/different body
        return {"status": 200, "headers": {}, "body": "alice@example.com"}

    res = rev.check_revocation(
        authed_instance=_inst(_AUTHED), logout_instance=_inst(_LOGOUT, "POST"),
        identity=_ctx(), scope_gate=_Gate(), send_fn=send,
        live_marker="alice@example.com")
    assert res["confirmed"] is False
    assert res["ran"] is True


def test_out_of_scope_authed_url_degrades():
    srv = FakeServer(authed_url=_AUTHED, logout_url=_LOGOUT, token_value=_TOKEN,
                     broken=True)

    class _DenyAll:
        def allows(self, url):
            return False

    res = rev.check_revocation(
        authed_instance=_inst(_AUTHED), logout_instance=_inst(_LOGOUT, "POST"),
        identity=_ctx(), scope_gate=_DenyAll(), send_fn=srv.send,
        live_marker="alice@example.com")
    assert res["ran"] is False and res["confirmed"] is False


# --- logout endpoint discovery (generic, not hardcoded) ---------------------

def test_find_logout_prefers_post_over_get():
    instances = [
        _inst("https://example.com/api/me"),
        _inst("https://example.com/api/auth/logout", "GET"),
        _inst("https://example.com/api/auth/logout", "POST"),
    ]
    got = rev.find_logout_endpoint(instances, [], _Gate())
    assert got is not None
    assert got["url"].endswith("/logout") and got["method"] == "POST"


def test_find_logout_matches_varied_spellings():
    for seg in ("logout", "signout", "sign-out", "log-out", "logoff", "sign_out"):
        url = f"https://example.com/users/{seg}"
        got = rev.find_logout_endpoint([_inst(url)], [], _Gate())
        assert got is not None and got["url"] == url


def test_find_logout_from_surface_when_no_instances():
    surface = [{"url": "https://example.com/account/logout", "method": "POST"}]
    got = rev.find_logout_endpoint([], surface, _Gate())
    assert got is not None and got["method"] == "POST"


def test_find_logout_none_when_absent():
    assert rev.find_logout_endpoint(
        [_inst("https://example.com/api/me")], [], _Gate()) is None


def test_find_logout_respects_scope():
    assert rev.find_logout_endpoint(
        [_inst("https://example.com/api/auth/logout", "POST")], [],
        _DenyLogout()) is None


# --- authed probe selection -------------------------------------------------

def test_authed_probe_prefers_identity_endpoint():
    instances = [
        _inst("https://example.com/static/app.js"),
        _inst("https://example.com/api/whoami"),
    ]
    got = rev.authed_probe_instance(_ctx(), instances)
    assert got is not None and "whoami" in got["url"]


def test_authed_probe_falls_back_to_probe_url():
    ctx = _ctx(probe_url="https://example.com/api/profile", live_marker="alice")
    got = rev.authed_probe_instance(ctx, [])
    assert got is not None and got["url"] == "https://example.com/api/profile"


def test_authed_probe_only_uses_get_instances():
    # A POST-only captured instance is never used as the read-only auth probe.
    instances = [_inst("https://example.com/api/orders", "POST")]
    got = rev.authed_probe_instance({"name": "x", "origin_apex": _APEX}, instances)
    # falls back to the apex root probe_url rather than the POST instance
    assert got["url"].startswith("https://example.com")
    assert got["method"] == "GET"


# --- run_host assembly ------------------------------------------------------

def test_run_host_confirmed_end_to_end(tmp_path: Path):
    apex_dir = tmp_path / "targets" / _APEX
    session_mod.save(apex_dir, _ctx(name="alice", live_marker="alice@example.com"))
    srv = FakeServer(authed_url=_AUTHED, logout_url=_LOGOUT, token_value=_TOKEN,
                     broken=True, whoami_body='{"email":"alice@example.com"}')

    def instances_fn(_apex_dir, _ctx_name):
        return [_inst(_AUTHED), _inst(_LOGOUT, "POST")]

    cases = rev.run_host("host.example.com", apex_dir=apex_dir, scope_gate=_Gate(),
                         send_fn=srv.send, live_ctxs=["alice"],
                         instances_fn=instances_fn)
    assert len(cases) == 1
    assert cases[0]["confirmed"] is True
    assert cases[0]["identity"] == "alice"

    surface = rev.cases_to_surface(cases, "host.example.com")
    assert len(surface) == 1
    s = surface[0]
    assert s["vuln_class"] == "broken-session-revocation"
    assert s["confidence"] == "strong"
    assert s["source"] == "revocation"
    assert s["auth_level"] == "authed"


def test_run_host_degrades_without_logout(tmp_path: Path):
    apex_dir = tmp_path / "targets" / _APEX
    session_mod.save(apex_dir, _ctx(name="alice"))

    def instances_fn(_a, _c):
        return [_inst(_AUTHED)]  # no logout endpoint anywhere

    cases = rev.run_host("h", apex_dir=apex_dir, scope_gate=_Gate(),
                         send_fn=lambda *a: {"status": 200, "headers": {}, "body": ""},
                         live_ctxs=["alice"], instances_fn=instances_fn)
    assert cases == []


def test_run_host_degrades_without_sessions(tmp_path: Path):
    cases = rev.run_host("h", apex_dir=tmp_path, scope_gate=_Gate(),
                         send_fn=lambda *a: {"status": 200}, live_ctxs=[],
                         instances_fn=lambda *a: [])
    assert cases == []


def test_cases_to_surface_skips_unconfirmed():
    cases = [{"confirmed": False, "url": _AUTHED, "method": "GET",
              "confidence": "none"}]
    assert rev.cases_to_surface(cases, "h") == []


def test_revocation_surface_is_authz_eligible():
    # A confirmed revocation case (source='revocation', non-object-scoped url) must
    # survive auth_hunt's authz worklist filter so it reaches the 7-Q gate.
    from amaterasu.agent import auth_hunt as ah
    cases = [{"confirmed": True, "url": _AUTHED, "method": "GET",
              "confidence": "strong", "why": "still authed after logout"}]
    surface = rev.cases_to_surface(cases, "h")
    assert ah.authz_eligible(surface[0]) is True
    kept, skipped = ah.select_authz_worklist(surface, confirmed=[])
    assert len(kept) == 1 and not skipped
