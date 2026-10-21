from amaterasu.agent import browser_transport as bt


def test_identity_cookie_value_prefers_named_session_cookie():
    ctx = {"cookies": {"ab_x": "1", "stripchat_com_sessionId": "SESS-A", "other": "z"}}
    assert bt.identity_cookie_value(ctx) == "SESS-A"


def test_identity_cookie_value_falls_back_to_first_nonempty():
    ctx = {"cookies": {"": "", "first": "V1", "second": "V2"}}
    assert bt.identity_cookie_value(ctx) == "V1"


def test_identity_cookie_value_none_when_no_cookies():
    assert bt.identity_cookie_value({"cookies": {}}) is None
    assert bt.identity_cookie_value({}) is None


def test_parse_cookie_header():
    assert bt._parse_cookie_header("a=1; stripchat_com_sessionId=SESS-A; b=2") == {
        "a": "1", "stripchat_com_sessionId": "SESS-A", "b": "2"}
    assert bt._parse_cookie_header("") == {}


def test_fetch_js_is_function_expr_with_url_and_no_cookie_header():
    js = bt._fetch_js("GET", "https://br.stripchat.com/api/front/v2/users/1/x",
                      {"accept": "application/json", "Cookie": "a=1"}, None)
    assert js.strip().startswith("async")          # function expression
    assert "credentials" in js and "include" in js
    assert "/api/front/v2/users/1/x" in js
    assert "Cookie" not in js                        # Cookie header stripped
    assert "accept" in js


def test_fetch_js_includes_body_for_post():
    js = bt._fetch_js("POST", "https://x.test/y", {}, '{"k":1}')
    assert "POST" in js and '{\\"k\\":1}' in js or '{"k":1}' in js


class _CDP:
    """Records raw-CDP navigate/eval calls keyed by port; eval reply per port."""
    def __init__(self, replies):  # replies: {port: reply_str}
        self.replies = replies
        self.nav = []          # [(port, origin)]
        self.evals = []        # [(port, expression)]

    def navigate_fn(self, port, url):
        self.nav.append((port, url))

    def eval_fn(self, port, expression):
        self.evals.append((port, expression))
        return self.replies[port]


def test_send_fn_routes_by_cookie_to_port_navigates_and_strips_cookie():
    cdp = _CDP({7001: '{"status":200,"body":"OWN","headers":{}}',
                7002: '{"status":403,"body":"denied","headers":{}}'})
    send = bt.make_browser_send_fn({"SESS-A": 7001, "SESS-B": 7002},
                                   navigate_fn=cdp.navigate_fn, eval_fn=cdp.eval_fn)
    r = send("GET", "https://x.test/api/1",
             {"Cookie": "junk=1; stripchat_com_sessionId=SESS-A", "accept": "application/json"},
             None)
    assert r["status"] == 200 and r["body"] == "OWN"
    # routed to A's port only; navigated that port to the request origin
    assert cdp.nav == [(7001, "https://x.test/")]
    assert [p for p, _ in cdp.evals] == [7001]
    assert "Cookie" not in cdp.evals[0][1]        # cookie stripped from emitted JS
    assert cdp.evals[0][1].startswith("(") and cdp.evals[0][1].endswith("()")  # IIFE


def test_send_fn_navigates_only_on_origin_change():
    cdp = _CDP({7001: '{"status":200,"body":"x","headers":{}}'})
    send = bt.make_browser_send_fn({"SESS-A": 7001},
                                   navigate_fn=cdp.navigate_fn, eval_fn=cdp.eval_fn)
    hdr = {"Cookie": "stripchat_com_sessionId=SESS-A"}
    send("GET", "https://x.test/api/1", hdr, None)
    send("GET", "https://x.test/api/2", hdr, None)   # same origin -> no re-nav
    send("GET", "https://y.test/api/3", hdr, None)    # new origin -> re-nav
    assert cdp.nav == [(7001, "https://x.test/"), (7001, "https://y.test/")]


def test_send_fn_fail_closed_on_unknown_identity():
    cdp = _CDP({7001: '{"status":200,"body":"x","headers":{}}'})
    send = bt.make_browser_send_fn({"SESS-A": 7001},
                                   navigate_fn=cdp.navigate_fn, eval_fn=cdp.eval_fn)
    r = send("GET", "https://x.test/api/1", {"Cookie": "stripchat_com_sessionId=NOPE"}, None)
    assert r["status"] == 0 and r["refused"] == "no-identity-context"
    assert cdp.nav == [] and cdp.evals == []          # never navigated or sent


def test_send_fn_browser_eval_error_is_refused():
    cdp = _CDP({7001: 'not json'})
    send = bt.make_browser_send_fn({"SESS-A": 7001},
                                   navigate_fn=cdp.navigate_fn, eval_fn=cdp.eval_fn)
    r = send("GET", "https://x.test/api/1", {"Cookie": "stripchat_com_sessionId=SESS-A"}, None)
    assert r["status"] == 0 and r["refused"] == "browser-eval-error"


def test_make_routed_send_fn_no_header_identities_returns_browser_unchanged():
    browser = lambda m, u, h, b: {"status": 200, "body": "B"}
    assert bt.make_routed_send_fn(browser, lambda *a: {"status": 1}, []) is browser


def test_make_routed_send_fn_routes_header_only_identity_raw_and_rest_browser():
    calls = []
    browser = lambda m, u, h, b: calls.append("browser") or {"status": 200, "body": "B"}
    raw = lambda m, u, h, b: calls.append("raw") or {"status": 200, "body": "R"}
    send = bt.make_routed_send_fn(browser, raw,
                                  [{"Authorization": "Bearer T1", "X-Tenant": "t"}])
    # full header set of the header-only identity (name case-insensitive) -> raw
    r = send("GET", "https://x.test/a", {"authorization": "Bearer T1", "X-Tenant": "t"}, None)
    assert r["body"] == "R"
    # a cookie request carries no matching header -> browser, unchanged
    r = send("GET", "https://x.test/a", {"Cookie": "sid=1"}, None)
    assert r["body"] == "B"
    # partial header match is NOT the identity -> browser (fail toward the existing path)
    r = send("GET", "https://x.test/a", {"Authorization": "Bearer T1"}, None)
    assert r["body"] == "B"
    assert calls == ["raw", "browser", "browser"]
