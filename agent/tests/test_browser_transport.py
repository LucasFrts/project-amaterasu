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
