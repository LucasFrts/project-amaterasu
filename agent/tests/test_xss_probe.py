from amaterasu.agent import xss_probe as xp


class _Gate:
    def allows(self, url):  # permissive scope gate for these unit tests
        return True


class _DenyGate:
    def allows(self, url):
        return False


def _send_fn_unused(method, url, headers, body):  # must NOT be called on skip paths
    raise AssertionError("send_fn called on a skip path")


def test_is_xss_matches_family():
    assert xp._is_xss("XSS") is True
    assert xp._is_xss("reflected-xss") is True
    assert xp._is_xss("cross-site-scripting") is True
    assert xp._is_xss("sqli") is False
    assert xp._is_xss("") is False


def test_injection_point_prefers_declared_param():
    assert xp._injection_point("https://h.t/x?a=1&b=2", "b") == "b"


def test_injection_point_falls_back_to_first_query_param():
    assert xp._injection_point("https://h.t/x?a=1&b=2", None) == "a"


def test_injection_point_none_without_param_or_query():
    assert xp._injection_point("https://h.t/x", None) is None


def test_probe_url_replaces_existing_param():
    url = xp._probe_url("https://h.t/x?a=1&b=2", "b", "MARK")
    assert "b=MARK" in url and "a=1" in url


def test_probe_url_appends_missing_param():
    url = xp._probe_url("https://h.t/x", "q", "MARK")
    assert "q=MARK" in url


def test_skip_reason_no_transport():
    assert xp.skip_reason({"vuln_class": "xss", "url": "https://h.t/x?a=1"},
                          send_fn=None) == "no_transport"


def test_skip_reason_not_xss():
    assert xp.skip_reason({"vuln_class": "sqli", "url": "https://h.t/x?a=1"},
                          send_fn=_send_fn_unused) == "not_xss"


def test_skip_reason_no_url():
    assert xp.skip_reason({"vuln_class": "xss", "url": ""},
                          send_fn=_send_fn_unused) == "no_url"


def test_skip_reason_no_injection_point():
    assert xp.skip_reason({"vuln_class": "xss", "url": "https://h.t/x"},
                          send_fn=_send_fn_unused) == "no_injection_point"


def test_skip_reason_runs_when_param_and_transport_present():
    assert xp.skip_reason({"vuln_class": "xss", "url": "https://h.t/x?a=1"},
                          send_fn=_send_fn_unused) is None
    assert xp.skip_reason({"vuln_class": "xss", "url": "https://h.t/x", "param": "q"},
                          send_fn=_send_fn_unused) is None


def test_xss_check_none_for_non_xss_class():
    assert xp.xss_check({"vuln_class": "sqli", "url": "https://h.t/x?a=1"},
                        scope_gate=_Gate(), send_fn=_send_fn_unused) is None


def test_xss_check_none_without_injection_point():
    assert xp.xss_check({"vuln_class": "xss", "url": "https://h.t/x"},
                        scope_gate=_Gate(), send_fn=_send_fn_unused) is None


def test_xss_check_reflected_true_when_marker_round_trips_unescaped():
    captured = {}

    def send_fn(method, url, headers, body):
        captured["url"] = url
        from urllib.parse import parse_qsl, urlsplit
        raw_param = dict(parse_qsl(urlsplit(url).query))["a"]
        # Echo the payload straight back, unescaped — a vulnerable app's behavior.
        return {"status": 200, "headers": {}, "body": f"<div>{raw_param}</div>"}

    cand = {"vuln_class": "xss", "url": "https://h.t/search?a=1"}
    out = xp.xss_check(cand, scope_gate=_Gate(), send_fn=send_fn)
    assert out is not None
    assert out["ran"] is True
    assert out["reflected"] is True
    assert out["escaped"] is False


def test_xss_check_escaped_true_when_marker_html_encoded():
    def send_fn(method, url, headers, body):
        from urllib.parse import parse_qsl, urlsplit
        raw = dict(parse_qsl(urlsplit(url).query))["a"]
        encoded = raw.replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
        return {"status": 200, "headers": {}, "body": f"<div>{encoded}</div>"}

    cand = {"vuln_class": "xss", "url": "https://h.t/search?a=1"}
    out = xp.xss_check(cand, scope_gate=_Gate(), send_fn=send_fn)
    assert out["reflected"] is False
    assert out["escaped"] is True


def test_xss_check_neither_when_marker_absent():
    def send_fn(method, url, headers, body):
        return {"status": 200, "headers": {}, "body": "<div>no trace here</div>"}

    cand = {"vuln_class": "xss", "url": "https://h.t/search?a=1"}
    out = xp.xss_check(cand, scope_gate=_Gate(), send_fn=send_fn)
    assert out["reflected"] is False
    assert out["escaped"] is False


def test_xss_check_none_when_out_of_scope():
    out = xp.xss_check({"vuln_class": "xss", "url": "https://h.t/x?a=1"},
                       scope_gate=_DenyGate(), send_fn=_send_fn_unused)
    assert out is None


def test_xss_check_never_raises_on_send_fn_exception():
    def boom(method, url, headers, body):
        raise RuntimeError("network exploded")

    out = xp.xss_check({"vuln_class": "xss", "url": "https://h.t/x?a=1"},
                       scope_gate=_Gate(), send_fn=boom)
    assert out is None


def test_xss_check_uses_declared_param_not_first_query_param():
    seen = {}

    def send_fn(method, url, headers, body):
        seen["url"] = url
        return {"status": 200, "headers": {}, "body": ""}

    cand = {"vuln_class": "xss", "url": "https://h.t/x?a=1&b=2", "param": "b"}
    xp.xss_check(cand, scope_gate=_Gate(), send_fn=send_fn)
    from urllib.parse import parse_qsl, urlsplit
    q = dict(parse_qsl(urlsplit(seen["url"]).query))
    assert q["a"] == "1"           # untouched
    assert q["b"].startswith('"><xss-')   # the declared param got the payload
