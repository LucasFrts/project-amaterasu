from amaterasu.agent.browser_backend import CDPBackend, make_dom_oracle


class _FakeLive:
    """Records (tool, args) and returns canned chrome-devtools-mcp text."""
    def __init__(self, texts):
        self.texts = texts
        self.calls = []

    def call(self, name, args):
        self.calls.append((name, args))
        return self.texts.get(name, "")


_NET_TEXT = ("reqid=1 GET https://h.test/api/orders/8 [200]\n"
             "reqid=2 POST https://h.test/api/pay [201]\n")
_DETAIL_TEXT = ("## Request https://h.test/api/orders/8\n"
                "### Request Headers\n"
                "- Cookie: sid=abc\n"
                "- Authorization: Bearer xyz\n"
                "### Response Body\n{}\n")


def test_observe_network_parses_rows():
    b = CDPBackend(_FakeLive({"list_network_requests": _NET_TEXT}))
    rows = b.observe_network()
    assert [r["reqid"] for r in rows] == [1, 2]
    assert rows[0]["method"] == "GET" and rows[0]["url"] == "https://h.test/api/orders/8"


def test_get_request_returns_url_and_headers():
    b = CDPBackend(_FakeLive({"get_network_request": _DETAIL_TEXT}))
    d = b.get_request(1)
    assert d["url"] == "https://h.test/api/orders/8"
    assert d["headers"]["Cookie"] == "sid=abc" and d["headers"]["Authorization"] == "Bearer xyz"


def test_get_request_passes_reqid_to_tool():
    live = _FakeLive({"get_network_request": _DETAIL_TEXT})
    CDPBackend(live).get_request(7)
    assert live.calls == [("get_network_request", {"reqid": 7})]


def test_snapshot_dom_calls_take_snapshot():
    live = _FakeLive({"take_snapshot": "TREE"})
    assert CDPBackend(live).snapshot_dom() == "TREE"
    assert live.calls == [("take_snapshot", {})]


def test_current_url_parses_root_web_area_from_fresh_snapshot():
    live = _FakeLive({"take_snapshot": 'uid=1_0 RootWebArea "App" url="https://h.test/x"\n'})
    b = CDPBackend(live)
    assert b.current_url() == "https://h.test/x"
    assert live.calls == [("take_snapshot", {})]


def test_drive_methods_route_to_right_tools_but_are_slice2():
    live = _FakeLive({})
    b = CDPBackend(live)
    b.navigate("https://h.test/x")
    b.click("uid-9")
    b.evaluate("() => 1")
    assert live.calls == [("navigate_page", {"url": "https://h.test/x"}),
                          ("click", {"uid": "uid-9"}),
                          ("evaluate_script", {"function": "() => 1"})]


# --- make_dom_oracle: the execution-side-effect adapter (FP-safe) -------------

class _DomBackend:
    """A BrowserBackend double: `evaluate` returns whatever the page's global
    read-back would serialize to. `nav` records navigations."""
    def __init__(self, eval_result):
        self._eval_result = eval_result
        self.nav = []
        self.evals = []

    def navigate(self, url):
        self.nav.append(url)

    def evaluate(self, script):
        self.evals.append(script)
        return self._eval_result


_PROBE = {"global": "__amat_xss_abcd__", "expect": "sentineltok99"}


def test_make_dom_oracle_confirms_on_executed_global():
    # The handler executed: window[global] === expect, so the evaluate read-back
    # returns the expect token -> global_set True.
    be = _DomBackend("sentineltok99")
    snap = make_dom_oracle(be)("http://h/x?q=p", _PROBE)
    assert snap["global_set"] is True
    assert be.nav == ["http://h/x?q=p"]        # navigated exactly once


def test_make_dom_oracle_reflection_without_execution_is_false():
    # FP GUARD: the payload was reflected into the DOM but the handler never ran,
    # so the global is unset and the read-back is empty -> global_set False, even
    # though the raw page body contained the marker text.
    be = _DomBackend("")
    snap = make_dom_oracle(be)("http://h/x?q=p", _PROBE)
    assert snap["global_set"] is False


def test_make_dom_oracle_immune_to_source_echo():
    # FP GUARD: even if the evaluate seam echoed its OWN expression source back,
    # that source carries the global NAME but never the `expect` sentinel, so a
    # source-echoing backend can never false-confirm.
    be = _DomBackend("() => (window['__amat_xss_abcd__'] || '')")
    snap = make_dom_oracle(be)("http://h/x?q=p", _PROBE)
    assert snap["global_set"] is False


def test_make_dom_oracle_navigate_error_is_none():
    class _Boom(_DomBackend):
        def navigate(self, url):
            raise RuntimeError("no browser")
    assert make_dom_oracle(_Boom(""))("http://h/x?q=p", _PROBE) is None


def test_make_dom_oracle_evaluate_error_is_none():
    class _Boom(_DomBackend):
        def evaluate(self, script):
            raise RuntimeError("eval failed")
    assert make_dom_oracle(_Boom(""))("http://h/x?q=p", _PROBE) is None


def test_make_dom_oracle_bad_probe_is_none():
    be = _DomBackend("sentineltok99")
    assert make_dom_oracle(be)("http://h/x?q=p", {"global": "", "expect": ""}) is None
    assert make_dom_oracle(be)("http://h/x?q=p", None) is None
    assert be.nav == []                         # never navigated without a probe


def test_open_cdp_backend_owns_live_browser_and_is_body_capable(tmp_path):
    """open_cdp_backend must return a USABLE backend (a live browser behind it --
    get_browser_backend(force='chrome') yields CDPBackend(live=None)) whose close()
    tears the LiveBrowser down exactly once."""
    from amaterasu.agent.browser_backend import open_cdp_backend

    events = []

    class _Live:
        def __init__(self, argv):
            events.append(("argv", argv))
        def __enter__(self):
            events.append("enter")
            return self
        def __exit__(self, *a):
            events.append("exit")
        def call(self, tool, args):
            return ""

    b = open_cdp_backend("t.com", tmp_path, ["t.com", "*.t.com"], live_factory=_Live)
    assert b.captures_request_body is True
    assert b._live is not None
    assert events[0][0] == "argv" and any("chrome-devtools-mcp" in a for a in events[0][1])
    b.close()
    b.close()
    assert events.count("exit") == 1
