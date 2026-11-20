"""Tests for the deterministic session-fixation oracle
(`agent/session_fixation.py`): capture the session id issued PRE-authentication ->
log in while holding that same id active -> replay an authed probe with the SAME
pre-auth id value. Still the SAME id AND now authenticated = CONFIRMED fixation
(the server failed to rotate the session id at the login boundary).

FP-safe, by construction:
  (1) the SAME id value (captured from the pre-auth Set-Cookie) feeds both the
      pre-login and post-login probes, so "a cookie exists" can never mint a confirm;
  (2) the id must read NOT authenticated BEFORE login and authenticated AFTER —
      a probe that was already authenticated pre-login can't establish fixation;
  (3) a server that ROTATES the id at login (issues a new value) leaves the old
      pre-auth value unauthenticated -> NOT confirmed (rotation is also detected
      explicitly from the login Set-Cookie).

This is the mirror image of `test_revocation.py` (login boundary instead of
logout). No network — the egress send_fn is a programmable fake."""
from __future__ import annotations

import json
from pathlib import Path

from amaterasu.agent import credentials as credentials_mod
from amaterasu.agent import session as session_mod
from amaterasu.agent import session_fixation as fx


class _Gate:
    def allows(self, url):
        return True


class _DenyAll:
    def allows(self, url):
        return False


_APEX = "example.com"
_BASE = f"https://{_APEX}"
_PROBE = f"{_BASE}/api/me"
_LOGIN = f"{_BASE}/login"
_COOKIE = "SESSIONID"
_PRE = "anon-SID-abcdef123456"          # the pre-auth (anonymous) session id
_AUTHVAL = "auth-SID-zzz987654321"      # a freshly-rotated authed id
_MARKER = "alice@example.com"
_WHOAMI = json.dumps({"username": "alice", "email": _MARKER, "id": "usr-abc12345"})
_LOGGEDOUT = json.dumps({"error": "Unauthorized, please log in"})


class FakeServer:
    """Models a server-side session store across the login boundary.

    - An anonymous GET (no session cookie presented) is issued a pre-auth id via
      Set-Cookie.
    - A GET authenticates iff the presented session id is in `authenticated`.
    - POST /login:
        * rotate=True  (SAFE): issues a brand-new id via Set-Cookie and authenticates
          THAT new value, leaving the presented pre-auth id unauthenticated.
        * rotate=False (BUG):  authenticates the SAME id the client presented — no
          rotation across the boundary == session fixation.
    """

    def __init__(self, *, rotate=False, preseed_authed=None):
        self.rotate = rotate
        self.authenticated = set(preseed_authed or [])
        self.calls = []

    @staticmethod
    def _cookies(headers):
        out = {}
        for seg in str((headers or {}).get("Cookie", "")).split(";"):
            name, _, val = seg.strip().partition("=")
            if name:
                out[name] = val
        return out

    def _authed_body(self, sid):
        if sid and sid in self.authenticated:
            return {"status": 200,
                    "headers": {"Content-Type": "application/json"},
                    "body": _WHOAMI}
        return {"status": 200, "headers": {}, "body": _LOGGEDOUT}

    def send(self, method, url, headers, body):
        self.calls.append((method, url))
        ck = self._cookies(headers)
        sid = ck.get(_COOKIE)
        if url == _PROBE and method == "GET":
            if not sid:
                # anonymous client -> hand out a pre-auth session id
                return {"status": 200,
                        "headers": {"Set-Cookie": f"{_COOKIE}={_PRE}; Path=/; HttpOnly"},
                        "body": _LOGGEDOUT}
            return self._authed_body(sid)
        if url == _LOGIN and method == "POST":
            hdrs = {}
            if self.rotate:
                self.authenticated.add(_AUTHVAL)
                hdrs["Set-Cookie"] = f"{_COOKIE}={_AUTHVAL}; Path=/; HttpOnly"
            else:
                # fixation: the presented id becomes authenticated, no rotation
                if sid:
                    self.authenticated.add(sid)
                else:
                    self.authenticated.add(_AUTHVAL)
                    hdrs["Set-Cookie"] = f"{_COOKIE}={_AUTHVAL}; Path=/"
            return {"status": 200, "headers": hdrs, "body": json.dumps({"login": "ok"})}
        return {"status": 404, "headers": {}, "body": "not found"}


def _probe(url=_PROBE):
    return {"method": "GET", "url": url, "headers": {}, "body": None}


def _login_req(url=_LOGIN):
    return {"method": "POST", "url": url,
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps({"username": "alice", "password": "pw"})}


def _authed_ctx(**over):
    ctx = {"name": "alice", "origin_apex": _APEX, "probe_url": _PROBE,
           "live_marker": _MARKER, "cookies": {_COOKIE: _AUTHVAL}}
    ctx.update(over)
    return ctx


# --- check_fixation: the core verdict ---------------------------------------

def test_fixation_confirmed_strong():
    # The authed ctx's own id is pre-authenticated so the baseline reads authed.
    srv = FakeServer(rotate=False, preseed_authed=[_AUTHVAL])
    res = fx.check_fixation(
        preauth_instance=_probe(), authed_instance=_probe(),
        login_request=_login_req(), scope_gate=_Gate(), send_fn=srv.send,
        live_marker=_MARKER, authed_identity=_authed_ctx(),
        authed_cookie_names={_COOKIE}, confirm=True)
    assert res["ran"] is True
    assert res["confirmed"] is True
    assert res["confidence"] == "strong"
    assert res["session_cookie"] == _COOKIE
    assert res["rotated"] is False
    assert res["pre_auth_status"] == 200 and res["post_status"] == 200
    assert res["login_status"] == 200
    # the pre-auth probe + the pre-login + post-login replays all happened
    assert srv.calls.count(("GET", _PROBE)) >= 3
    assert ("POST", _LOGIN) in srv.calls


def test_rotated_session_is_not_confirmed():
    # SAFE server: the id is rotated at login, so the pre-auth id never authenticates.
    srv = FakeServer(rotate=True, preseed_authed=[_AUTHVAL])
    res = fx.check_fixation(
        preauth_instance=_probe(), authed_instance=_probe(),
        login_request=_login_req(), scope_gate=_Gate(), send_fn=srv.send,
        live_marker=_MARKER, authed_identity=_authed_ctx(),
        authed_cookie_names={_COOKIE}, confirm=True)
    assert res["ran"] is True
    assert res["confirmed"] is False
    assert res["rotated"] is True
    assert "rotat" in res["reason"]


def test_preauth_already_authenticated_cannot_test():
    # The pre-auth id is treated as authenticated even before login (e.g. the probe
    # is public, or the server pre-authenticates anon sessions): no fixation claim
    # can be established.
    srv = FakeServer(rotate=False, preseed_authed=[_PRE, _AUTHVAL])
    res = fx.check_fixation(
        preauth_instance=_probe(), authed_instance=_probe(),
        login_request=_login_req(), scope_gate=_Gate(), send_fn=srv.send,
        live_marker=_MARKER, authed_identity=_authed_ctx(),
        authed_cookie_names={_COOKIE}, confirm=True)
    assert res["ran"] is False
    assert res["confirmed"] is False
    assert "already" in res["reason"]
    # FP-safety: we never drove the login once the precondition failed.
    assert ("POST", _LOGIN) not in srv.calls


def test_login_not_executed_cannot_test():
    srv = FakeServer(rotate=False, preseed_authed=[_AUTHVAL])
    res = fx.check_fixation(
        preauth_instance=_probe(), authed_instance=_probe(),
        login_request=_login_req("https://example.com/nope"),  # 404 login
        scope_gate=_Gate(), send_fn=srv.send, live_marker=_MARKER,
        authed_identity=_authed_ctx(), authed_cookie_names={_COOKIE}, confirm=True)
    assert res["ran"] is False
    assert res["confirmed"] is False
    assert "login" in res["reason"]


def test_no_preauth_session_degrades():
    # Server issues no Set-Cookie on the anonymous probe -> no pre-auth id to fix.
    def send(method, url, headers, body):
        if method == "GET":
            return {"status": 200, "headers": {}, "body": _LOGGEDOUT}
        return {"status": 200, "headers": {}, "body": "ok"}

    res = fx.check_fixation(
        preauth_instance=_probe(), authed_instance=_probe(),
        login_request=_login_req(), scope_gate=_Gate(), send_fn=send,
        live_marker=_MARKER, confirm=True)
    assert res["ran"] is False
    assert res["confirmed"] is False
    assert "pre-auth" in res["reason"] or "preauth" in res["reason"]


def test_explicit_rotation_guard_blocks_confirm():
    # Pathological server: login BOTH authenticates the presented pre-auth id AND
    # rotates (issues a new Set-Cookie value). The explicit rotation detection from the
    # login Set-Cookie must block the confirm even though step 4 would read authed.
    authed = {_AUTHVAL}

    def send(method, url, headers, body):
        ck = FakeServer._cookies(headers)
        sid = ck.get(_COOKIE)
        if url == _PROBE and method == "GET":
            if not sid:
                return {"status": 200,
                        "headers": {"Set-Cookie": f"{_COOKIE}={_PRE}; Path=/"},
                        "body": _LOGGEDOUT}
            return ({"status": 200, "headers": {"Content-Type": "application/json"},
                     "body": _WHOAMI} if sid in authed
                    else {"status": 200, "headers": {}, "body": _LOGGEDOUT})
        if url == _LOGIN and method == "POST":
            if sid:
                authed.add(sid)                 # old value kept valid (would be a confirm)
            return {"status": 200,
                    "headers": {"Set-Cookie": f"{_COOKIE}={_AUTHVAL}; Path=/"},  # but rotated
                    "body": json.dumps({"login": "ok"})}
        return {"status": 404, "headers": {}, "body": "nf"}

    res = fx.check_fixation(
        preauth_instance=_probe(), authed_instance=_probe(),
        login_request=_login_req(), scope_gate=_Gate(), send_fn=send,
        live_marker=_MARKER, authed_identity=_authed_ctx(),
        authed_cookie_names={_COOKIE}, confirm=True)
    assert res["rotated"] is True
    assert res["confirmed"] is False


def test_out_of_scope_degrades():
    srv = FakeServer(rotate=False, preseed_authed=[_AUTHVAL])
    res = fx.check_fixation(
        preauth_instance=_probe(), authed_instance=_probe(),
        login_request=_login_req(), scope_gate=_DenyAll(), send_fn=srv.send,
        live_marker=_MARKER, confirm=True)
    assert res["ran"] is False and res["confirmed"] is False


def test_same_id_value_is_used_for_both_probes():
    # The exact pre-auth value must be what proves fixation (not merely "a cookie").
    seen_cookies = []

    srv = FakeServer(rotate=False, preseed_authed=[_AUTHVAL])
    real_send = srv.send

    def send(method, url, headers, body):
        if method == "GET" and url == _PROBE:
            seen_cookies.append(FakeServer._cookies(headers).get(_COOKIE))
        return real_send(method, url, headers, body)

    res = fx.check_fixation(
        preauth_instance=_probe(), authed_instance=_probe(),
        login_request=_login_req(), scope_gate=_Gate(), send_fn=send,
        live_marker=_MARKER, authed_identity=_authed_ctx(),
        authed_cookie_names={_COOKIE}, confirm=True)
    assert res["confirmed"] is True
    # the pre-login probe and the post-login probe carried the IDENTICAL pre-auth id
    with_pre = [c for c in seen_cookies if c == _PRE]
    assert len(with_pre) >= 2


# --- find_login_request (the "find" shape) ----------------------------------

def _store():
    return {"users": [{"label": "alice", "username": "alice", "password": "pw"},
                      {"label": "bob", "username": "bob", "password": "pw2"}],
            "login": {"method": "POST", "path": "/login", "content": "json",
                      "fields": {"username": "username", "password": "password"},
                      "probe_path": "/api/me", "live_marker": _MARKER}}


def test_find_login_request_builds_from_descriptor():
    req = fx.find_login_request(_store(), _BASE, _Gate())
    assert req is not None
    assert req["method"] == "POST"
    assert req["url"] == _LOGIN
    assert "username" in req["body"]


def test_find_login_request_none_without_descriptor():
    assert fx.find_login_request({"users": [{"label": "a", "username": "a",
                                             "password": "p"}]}, _BASE, _Gate()) is None


def test_find_login_request_respects_scope():
    assert fx.find_login_request(_store(), _BASE, _DenyAll()) is None


# --- run_host assembly ------------------------------------------------------

def test_run_host_confirmed_end_to_end(tmp_path: Path):
    apex_dir = tmp_path / "targets" / _APEX
    session_mod.save(apex_dir, _authed_ctx())
    credentials_mod.save(apex_dir, _store())
    srv = FakeServer(rotate=False, preseed_authed=[_AUTHVAL])

    cases = fx.run_host(_APEX, apex_dir=apex_dir, scope_gate=_Gate(),
                        send_fn=srv.send, live_ctxs=["alice"])
    assert len(cases) == 1
    assert cases[0]["confirmed"] is True
    assert cases[0]["identity"] == "alice"

    surface = fx.cases_to_surface(cases, _APEX)
    assert len(surface) == 1
    s = surface[0]
    assert s["vuln_class"] == "session-fixation"
    assert s["confidence"] == "strong"
    assert s["source"] == "session-fixation"
    assert s["auth_level"] == "authed"


def test_run_host_safe_server_no_confirm(tmp_path: Path):
    apex_dir = tmp_path / "targets" / _APEX
    session_mod.save(apex_dir, _authed_ctx())
    credentials_mod.save(apex_dir, _store())
    srv = FakeServer(rotate=True, preseed_authed=[_AUTHVAL])

    cases = fx.run_host(_APEX, apex_dir=apex_dir, scope_gate=_Gate(),
                        send_fn=srv.send, live_ctxs=["alice"])
    assert len(cases) == 1
    assert cases[0]["confirmed"] is False
    assert fx.cases_to_surface(cases, _APEX) == []


def test_run_host_degrades_without_login_flow(tmp_path: Path):
    apex_dir = tmp_path / "targets" / _APEX
    session_mod.save(apex_dir, _authed_ctx())
    # credentials with NO login descriptor -> no driveable login flow
    credentials_mod.save(apex_dir, {"users": [{"label": "a", "username": "a",
                                               "password": "p"}]})
    cases = fx.run_host(_APEX, apex_dir=apex_dir, scope_gate=_Gate(),
                        send_fn=lambda *a: {"status": 200, "headers": {}, "body": ""},
                        live_ctxs=["alice"])
    assert cases == []


def test_run_host_degrades_without_sessions_or_creds(tmp_path: Path):
    cases = fx.run_host(_APEX, apex_dir=tmp_path, scope_gate=_Gate(),
                        send_fn=lambda *a: {"status": 200}, live_ctxs=[])
    assert cases == []


def test_cases_to_surface_skips_unconfirmed():
    cases = [{"confirmed": False, "url": _PROBE, "method": "GET",
              "confidence": "none"}]
    assert fx.cases_to_surface(cases, "h") == []


def test_fixation_surface_is_authz_eligible():
    from amaterasu.agent import auth_hunt as ah
    cases = [{"confirmed": True, "url": _PROBE, "method": "GET",
              "confidence": "strong", "why": "pre-auth id valid after login"}]
    surface = fx.cases_to_surface(cases, "h")
    assert ah.authz_eligible(surface[0]) is True
    kept, skipped = ah.select_authz_worklist(surface, confirmed=[])
    assert len(kept) == 1 and not skipped
