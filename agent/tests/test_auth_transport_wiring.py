import json, types
from amaterasu.agent import orchestrator as o
from amaterasu.agent import session as session_mod


def _write_ctx(tmp_path, name, sess_val):
    session_mod.save(tmp_path, {"name": name, "origin_apex": "x.test",
                                "cookies": {"stripchat_com_sessionId": sess_val},
                                "headers": {}, "probe_url": f"https://x.test/api/{name}"})


def _write_ctx_no_preferred_cookie(tmp_path, name, cookie_val):
    """A context lacking the preferred `stripchat_com_sessionId` cookie, so
    identity_cookie_value falls back to the first non-empty cookie value."""
    session_mod.save(tmp_path, {"name": name, "origin_apex": "x.test",
                                "cookies": {"other_cookie": cookie_val},
                                "headers": {}, "probe_url": f"https://x.test/api/{name}"})


class _FakeBackend:
    def __init__(self, name):
        self.name = name; self.navigated = []; self.calls = []
        self.cookies_set = []; self.events = []
    def set_cookies(self, cookies, domain):
        self.cookies_set.append((cookies, domain)); self.events.append("set_cookies")
        return len(cookies)
    def navigate(self, url):
        self.navigated.append(url); self.events.append("navigate")
    def evaluate(self, js):
        self.calls.append(js)
        return json.dumps({"status": 200, "body": self.name, "headers": {}})


def test_build_auth_send_fn_warms_and_routes(tmp_path):
    _write_ctx(tmp_path, "userA", "SESS-A")
    _write_ctx(tmp_path, "userB", "SESS-B")
    backends = {"userA": _FakeBackend("A"), "userB": _FakeBackend("B")}
    factory = types.SimpleNamespace(backend=lambda c: backends[c])

    send = o.build_auth_send_fn(tmp_path, ["userA", "userB"], factory, warm=True)
    # each context warmed to its probe_url
    assert backends["userA"].navigated == ["https://x.test/api/userA"]
    # cookies injected into the jar (domain = "." + origin_apex) BEFORE navigation,
    # else the probe hits the authed endpoint logged-out
    assert backends["userA"].cookies_set == [({"stripchat_com_sessionId": "SESS-A"}, ".x.test")]
    assert backends["userA"].events == ["set_cookies", "navigate"]
    # a request carrying B's session cookie routes to backend B
    r = send("GET", "https://x.test/api/z", {"Cookie": "stripchat_com_sessionId=SESS-B"}, None)
    assert r["status"] == 200 and r["body"] == "B"


def test_build_auth_send_fn_refuses_colliding_routing_keys(tmp_path):
    """Two identities that fall back to the SAME routing key (no preferred
    stripchat_com_sessionId cookie, same first non-empty cookie value) must NOT
    silently overwrite each other in backends_by_cookie. A request carrying the
    shared key must be refused (fail-closed), and neither backend may be
    evaluated -- routing a request to the wrong identity would produce a real
    response read as a bogus cross-account IDOR verdict."""
    _write_ctx_no_preferred_cookie(tmp_path, "userA", "SHARED-KEY")
    _write_ctx_no_preferred_cookie(tmp_path, "userB", "SHARED-KEY")
    backends = {"userA": _FakeBackend("A"), "userB": _FakeBackend("B")}
    factory = types.SimpleNamespace(backend=lambda c: backends[c])

    send = o.build_auth_send_fn(tmp_path, ["userA", "userB"], factory, warm=True)
    r = send("GET", "https://x.test/api/z", {"Cookie": "other_cookie=SHARED-KEY"}, None)
    assert r["status"] == 0 and r["refused"] == "no-identity-context"
    assert backends["userA"].calls == []
    assert backends["userB"].calls == []
