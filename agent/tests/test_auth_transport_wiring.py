import types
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
    """Per-context backend stub. `.port` is the routing target; `.set_cookies` records
    the injected AuthContext jar (the send_fn drives raw CDP via injected seams, so no
    evaluate/navigate here)."""
    def __init__(self, name, port):
        self.name = name; self.port = port; self.cookies_set = []
    def set_cookies(self, cookies, domain):
        self.cookies_set.append((cookies, domain)); return len(cookies)


class _CDP:
    def __init__(self, replies): self.replies = replies; self.nav = []; self.evals = []
    def navigate_fn(self, port, url): self.nav.append((port, url))
    def eval_fn(self, port, expr): self.evals.append((port, expr)); return self.replies[port]


def test_build_auth_send_fn_injects_cookies_and_routes_by_port(tmp_path):
    _write_ctx(tmp_path, "userA", "SESS-A")
    _write_ctx(tmp_path, "userB", "SESS-B")
    backends = {"userA": _FakeBackend("A", 7001), "userB": _FakeBackend("B", 7002)}
    factory = types.SimpleNamespace(backend=lambda c: backends[c])
    cdp = _CDP({7001: '{"status":200,"body":"A","headers":{}}',
                7002: '{"status":200,"body":"B","headers":{}}'})

    send = o.build_auth_send_fn(tmp_path, ["userA", "userB"], factory, warm=True,
                                navigate_fn=cdp.navigate_fn, eval_fn=cdp.eval_fn)
    # cookies injected into each context jar (domain = "." + origin_apex)
    assert backends["userA"].cookies_set == [({"stripchat_com_sessionId": "SESS-A"}, ".x.test")]
    assert backends["userB"].cookies_set == [({"stripchat_com_sessionId": "SESS-B"}, ".x.test")]
    # a request carrying B's session cookie routes to B's PORT (7002)
    r = send("GET", "https://x.test/api/z", {"Cookie": "stripchat_com_sessionId=SESS-B"}, None)
    assert r["status"] == 200 and r["body"] == "B"
    assert [p for p, _ in cdp.evals] == [7002]
    assert cdp.nav == [(7002, "https://x.test/")]


def test_build_auth_send_fn_refuses_colliding_routing_keys(tmp_path):
    """Two identities that fall back to the SAME routing key (no preferred
    stripchat_com_sessionId cookie, same first non-empty cookie value) must NOT
    silently overwrite each other in ports_by_cookie. A request carrying the shared
    key must be refused (fail-closed), and NEITHER port may be navigated/evaluated --
    routing to the wrong identity would produce a real response read as a bogus
    cross-account IDOR verdict."""
    _write_ctx_no_preferred_cookie(tmp_path, "userA", "SHARED-KEY")
    _write_ctx_no_preferred_cookie(tmp_path, "userB", "SHARED-KEY")
    backends = {"userA": _FakeBackend("A", 7001), "userB": _FakeBackend("B", 7002)}
    factory = types.SimpleNamespace(backend=lambda c: backends[c])
    cdp = _CDP({7001: "x", 7002: "x"})

    send = o.build_auth_send_fn(tmp_path, ["userA", "userB"], factory, warm=True,
                                navigate_fn=cdp.navigate_fn, eval_fn=cdp.eval_fn)
    r = send("GET", "https://x.test/api/z", {"Cookie": "other_cookie=SHARED-KEY"}, None)
    assert r["status"] == 0 and r["refused"] == "no-identity-context"
    assert cdp.nav == [] and cdp.evals == []


def _write_header_only_ctx(tmp_path, name, token):
    session_mod.save(tmp_path, {"name": name, "origin_apex": "x.test", "cookies": {},
                                "headers": {"Authorization": f"Bearer {token}"},
                                "probe_url": f"https://x.test/api/{name}"})


def test_header_only_identity_is_not_dropped_and_routes_raw(tmp_path):
    """A cookieless bearer identity used to be `continue`d (silently excluded from
    auth_hunt). It must now reach the raw transport, while the cookie identity keeps
    the browser path."""
    _write_ctx(tmp_path, "userA", "SESS-A")
    _write_header_only_ctx(tmp_path, "tokenB", "TOK-B")
    backends = {"userA": _FakeBackend("A", 7001), "userB": _FakeBackend("B", 7002)}
    factory = types.SimpleNamespace(backend=lambda c: backends[c])
    cdp = _CDP({7001: '{"status":200,"body":"A","headers":{}}'})
    raw_calls = []

    def raw(method, url, headers, body):
        raw_calls.append(headers)
        return {"status": 200, "headers": {}, "body": "RAW"}

    send = o.build_auth_send_fn(tmp_path, ["userA", "tokenB"], factory, warm=True,
                                navigate_fn=cdp.navigate_fn, eval_fn=cdp.eval_fn,
                                raw_send_fn=raw)
    r = send("GET", "https://x.test/api/t", {"Authorization": "Bearer TOK-B"}, None)
    assert r == {"status": 200, "headers": {}, "body": "RAW"}
    assert raw_calls == [{"Authorization": "Bearer TOK-B"}]
    assert cdp.evals == [], "a header-only identity must never reach the browser"
    r = send("GET", "https://x.test/api/z", {"Cookie": "stripchat_com_sessionId=SESS-A"}, None)
    assert r["body"] == "A" and [p for p, _ in cdp.evals] == [7001]


def test_header_only_sessions_detection(tmp_path):
    _write_ctx(tmp_path, "userA", "SESS-A")
    _write_header_only_ctx(tmp_path, "tokenB", "TOK-B")
    assert o._header_only_sessions(tmp_path, ["userA", "tokenB"]) == ["tokenB"]
    assert o._header_only_sessions(tmp_path, []) == []
