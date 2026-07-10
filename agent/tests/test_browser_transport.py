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
