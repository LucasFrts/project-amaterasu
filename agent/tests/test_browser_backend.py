import pytest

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
    snap = make_dom_oracle(be, bootstrap_s=0.0)("http://h/x?q=p", _PROBE)
    assert snap["global_set"] is True
    assert be.nav == ["http://h/x?q=p"]        # navigated exactly once


def test_make_dom_oracle_reflection_without_execution_is_false():
    # FP GUARD: the payload was reflected into the DOM but the handler never ran,
    # so the global is unset and the read-back is empty -> global_set False, even
    # though the raw page body contained the marker text.
    be = _DomBackend("")
    snap = make_dom_oracle(be, settle_s=0.0, bootstrap_s=0.0)("http://h/x?q=p", _PROBE)
    assert snap["global_set"] is False


def test_make_dom_oracle_immune_to_source_echo():
    # FP GUARD: even if the evaluate seam echoed its OWN expression source back,
    # that source carries the global NAME but never the `expect` sentinel, so a
    # source-echoing backend can never false-confirm.
    be = _DomBackend("() => (window['__amat_xss_abcd__'] || '')")
    snap = make_dom_oracle(be, settle_s=0.0, bootstrap_s=0.0)("http://h/x?q=p", _PROBE)
    assert snap["global_set"] is False


def test_make_dom_oracle_navigate_error_is_none():
    class _Boom(_DomBackend):
        def navigate(self, url):
            raise RuntimeError("no browser")
    assert make_dom_oracle(_Boom(""), bootstrap_s=0.0)("http://h/x?q=p", _PROBE) is None


def test_make_dom_oracle_evaluate_error_is_none():
    class _Boom(_DomBackend):
        def evaluate(self, script):
            raise RuntimeError("eval failed")
    assert make_dom_oracle(_Boom(""), settle_s=0.0, bootstrap_s=0.0)("http://h/x?q=p", _PROBE) is None


def test_make_dom_oracle_bad_probe_is_none():
    be = _DomBackend("sentineltok99")
    assert make_dom_oracle(be, bootstrap_s=0.0)("http://h/x?q=p", {"global": "", "expect": ""}) is None
    assert make_dom_oracle(be, bootstrap_s=0.0)("http://h/x?q=p", None) is None
    assert be.nav == []                         # never navigated without a probe


# --- FIX #3: JS-dialog auto-dismiss + dialog_fired conversion channel ----------

_DIALOG_TEXT = ("# Open dialog\n"
                "alert: XSS-fired-here\n"
                "Call handle_dialog to handle it before continuing.\n")


def test_cdpbackend_navigate_auto_dismisses_open_dialog():
    # A dialog opened during navigation (chrome-devtools-mcp leaves it OPEN) is
    # detected, recorded, and dismissed via handle_dialog so the next tool call
    # does not wedge.
    live = _FakeLive({"navigate_page": _DIALOG_TEXT})
    b = CDPBackend(live)
    b.navigate("http://h/x?q=%22%3E%3Cscript%3Ealert(1)%3C/script%3E")
    assert ("handle_dialog", {"action": "dismiss"}) in live.calls
    popped = b.pop_dialog()
    assert popped == {"message": "XSS-fired-here"}
    assert b.pop_dialog() is None               # consumed exactly once


def test_cdpbackend_no_dialog_no_extra_calls():
    # FP/regression: a plain navigate with no dialog notice never calls
    # handle_dialog and records nothing.
    live = _FakeLive({"navigate_page": "navigated to http://h/x"})
    b = CDPBackend(live)
    b.navigate("http://h/x")
    assert live.calls == [("navigate_page", {"url": "http://h/x"})]
    assert b.pop_dialog() is None


def test_cdpbackend_evaluate_still_returns_text_and_guards_dialog():
    live = _FakeLive({"evaluate_script": _DIALOG_TEXT})
    b = CDPBackend(live)
    out = b.evaluate("() => 1")
    assert out == _DIALOG_TEXT                   # evaluate still returns the raw text
    assert ("handle_dialog", {"action": "dismiss"}) in live.calls
    assert b.pop_dialog()["message"] == "XSS-fired-here"


class _DialogBackend(_DomBackend):
    """A backend whose navigate simulates Page.javascriptDialogOpening: it records a
    fired dialog that pop_dialog() then yields (auto-dismiss modelled — navigate does
    NOT block)."""
    def __init__(self, eval_result, *, fires_dialog):
        super().__init__(eval_result)
        self._fires = fires_dialog
        self._dialog = None

    def navigate(self, url):
        super().navigate(url)
        if self._fires:
            self._dialog = {"message": "fired"}

    def pop_dialog(self):
        d, self._dialog = self._dialog, None
        return d


def test_make_dom_oracle_confirms_via_dialog_fired():
    # An alert()-style payload fired a real dialog during the probe navigation ->
    # dialog_fired True (no block), even though the global channel stayed unset.
    be = _DialogBackend("", fires_dialog=True)
    snap = make_dom_oracle(be, bootstrap_s=0.0)("http://h/x?q=p", _PROBE)
    assert snap["global_set"] is False
    assert snap["dialog_fired"] is True
    assert be.nav == ["http://h/x?q=p"]          # returned fast, navigated once


def test_make_dom_oracle_reflection_only_dialog_fired_false():
    # FP-safety: a reflection-only page fired NO dialog -> dialog_fired False.
    be = _DialogBackend("", fires_dialog=False)
    snap = make_dom_oracle(be, settle_s=0.0, bootstrap_s=0.0)("http://h/x?q=p", _PROBE)
    assert snap["dialog_fired"] is False
    assert snap["global_set"] is False


def test_make_dom_oracle_clears_stale_dialog_before_probe():
    # FP-safety: a dialog left over from a prior navigation must not confirm THIS
    # probe. The oracle clears the slot before navigating; a backend that does not
    # re-fire reports dialog_fired False.
    be = _DialogBackend("", fires_dialog=False)
    be._dialog = {"message": "stale from an earlier page"}
    snap = make_dom_oracle(be, settle_s=0.0, bootstrap_s=0.0)("http://h/x?q=p", _PROBE)
    assert snap["dialog_fired"] is False


def test_make_dom_oracle_backend_without_pop_dialog_reports_false():
    # A plain backend (no pop_dialog) keeps the old contract: dialog_fired False.
    be = _DomBackend("sentineltok99")
    snap = make_dom_oracle(be, bootstrap_s=0.0)("http://h/x?q=p", _PROBE)
    assert snap["global_set"] is True and snap["dialog_fired"] is False


class _AsyncRenderBackend(_DomBackend):
    """A SPA double: the payload executes only AFTER a few render ticks, so the
    first `fire_after` read-backs return empty and later ones return the token —
    exactly the warm hash-route render race measured live on juice-shop."""
    def __init__(self, token, *, fire_after):
        super().__init__("")
        self._token = token
        self._fire_after = fire_after

    def evaluate(self, script):
        self.evals.append(script)
        return self._token if len(self.evals) > self._fire_after else ""


def test_make_dom_oracle_polls_until_async_render_fires():
    # The handler executes a couple of render ticks after navigate; a single read
    # would miss it. The settle poll catches it and confirms.
    be = _AsyncRenderBackend("sentineltok99", fire_after=2)
    snap = make_dom_oracle(be, settle_s=5.0, step_s=0.01, bootstrap_s=0.0)("http://h/x?q=p", _PROBE)
    assert snap["global_set"] is True
    assert be.nav == ["http://h/x?q=p"]          # navigated exactly once
    assert len(be.evals) >= 3                     # polled past the empty reads


def test_make_dom_oracle_never_executes_returns_false_dict_not_none():
    # A payload that never executes polls out and reports a (False) side-effect dict
    # — the page WAS read, so this is a definite negative, not UNKNOWN(None).
    be = _DomBackend("")
    snap = make_dom_oracle(be, settle_s=0.0, bootstrap_s=0.0)("http://h/x?q=p", _PROBE)
    assert snap is not None and snap["global_set"] is False


def test_make_dom_oracle_confirms_on_first_read_without_waiting():
    # When the global is already set, the poll breaks immediately (no extra reads).
    be = _DomBackend("sentineltok99")
    snap = make_dom_oracle(be, settle_s=5.0, step_s=5.0, bootstrap_s=0.0)("http://h/x?q=p", _PROBE)
    assert snap["global_set"] is True
    assert len(be.evals) == 1                     # returned on the first read


def test_make_dom_oracle_dialog_fired_confirms_via_oracle():
    # End-to-end through xss_dom_oracle: a fired dialog == executed.
    from amaterasu.agent.xss_dom_oracle import xss_dom_check

    class _Allow:
        def allows(self, url):
            return True

    be = _DialogBackend("", fires_dialog=True)
    out = xss_dom_check({"vuln_class": "xss", "url": "http://h/app?q=v", "param": "q"},
                        scope_gate=_Allow(), dom_oracle_fn=make_dom_oracle(be, bootstrap_s=0.0))
    assert out is not None and out["executed"] is True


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


# --- B fix (2026-11-29 eval hang): open_cdp_backend profile-lock cleanup + bounded
# readiness probe. A chrome left over from a crashed prior run holds the persistent
# per-apex profile's SingletonLock; the next chrome-devtools-mcp chrome child blocked
# on launch, every navigate timed out at CRAWL_TIMEOUT_S=180s, and the DOM oracle
# ground through 24 dom candidates x the payload battery for ~3h. Fix: remove the
# stale lock before launch + probe the backend once and fail fast (raise) so the
# existing _dom_oracle_fn exception-latch degrades instead of hanging. ---


class _OwnableLive:
    """LiveBrowser-shaped fake: context manager + .call(). `mode='hang'` makes the
    readiness navigate raise (a locked/unreachable chrome), 'ok' answers normally."""
    def __init__(self, argv=None, *, mode="ok"):
        self.argv = argv
        self.mode = mode
        self.calls = []
        self.entered = False
        self.exited = False

    def __enter__(self):
        self.entered = True
        return self

    def __exit__(self, *exc):
        self.exited = True
        return False

    def call(self, name, args):
        self.calls.append((name, args))
        if self.mode == "hang":
            raise TimeoutError("navigate_page hung on SingletonLock")
        if name == "take_snapshot":
            return 'uid=1_0 RootWebArea "App" url="about:blank"\n'
        return "navigated"


def test_clear_stale_profile_locks_removes_singleton_files(tmp_path):
    from amaterasu.agent import browser as B
    prof = tmp_path / "chrome-profile"
    prof.mkdir()
    (prof / "SingletonCookie").write_text("x")
    (prof / "SingletonSocket").write_text("x")
    (prof / "SingletonLock").symlink_to("host-99999")   # dangling, like real chrome
    keep = prof / "Cookies"
    keep.write_text("real")
    B.clear_stale_profile_locks(tmp_path)
    assert not (prof / "SingletonLock").is_symlink()
    assert not (prof / "SingletonCookie").exists()
    assert not (prof / "SingletonSocket").exists()
    assert keep.exists()   # only the lock artifacts go, real profile data stays


def test_clear_stale_profile_locks_noop_when_absent(tmp_path):
    from amaterasu.agent import browser as B
    B.clear_stale_profile_locks(tmp_path)   # no profile dir yet -> silent, never raises


def test_open_cdp_backend_clears_locks_before_launch(tmp_path):
    from amaterasu.agent import browser_backend as bb
    prof = tmp_path / "chrome-profile"
    prof.mkdir()
    (prof / "SingletonLock").symlink_to("host-1")
    seen = {}

    def factory(argv):
        seen["lock_gone"] = not (prof / "SingletonLock").is_symlink()
        return _OwnableLive(argv, mode="ok")

    be = bb.open_cdp_backend("h.test", tmp_path, ["h.test"], live_factory=factory)
    assert seen["lock_gone"] is True   # cleared BEFORE the browser spawned
    be.close()


def test_open_cdp_backend_returns_backend_when_probe_ok(tmp_path):
    from amaterasu.agent import browser_backend as bb
    live = _OwnableLive(mode="ok")
    be = bb.open_cdp_backend("h.test", tmp_path, ["h.test"], live_factory=lambda a: live)
    assert isinstance(be, bb._OwnedCDPBackend)
    assert live.entered
    assert any(c[0] == "navigate_page" for c in live.calls)   # readiness probe fired


def test_open_cdp_backend_raises_and_closes_when_probe_hangs(tmp_path):
    from amaterasu.agent import browser_backend as bb
    live = _OwnableLive(mode="hang")
    with pytest.raises(RuntimeError):
        bb.open_cdp_backend("h.test", tmp_path, ["h.test"], live_factory=lambda a: live)
    assert live.exited   # the dead backend is torn down, never returned/leaked


# --- B fix part 2 (2026-11-29 slow-grind): a wedged/slow chrome returns None per
# oracle call (navigate/evaluate timed out); without a latch the oracle grinds every
# candidate x the payload battery at the per-call timeout (~2.4h for 24 dom-sinks).
# DomOracleGuard latches dead after N consecutive Nones, and the oracle backend uses
# a SHORT per-call timeout (not CRAWL_TIMEOUT_S=180) so each wedged call fails fast. ---


def test_dom_oracle_guard_latches_after_consecutive_backend_errors():
    from amaterasu.agent.browser_backend import DomOracleGuard
    g = DomOracleGuard(dead_streak=3)
    assert g.record(None) is None and not g.dead
    assert not g.dead                                  # 1 None
    g.record(None)
    assert not g.dead                                  # 2 Nones
    g.record(None)
    assert g.dead                                      # 3 Nones -> latched


def test_dom_oracle_guard_non_none_result_resets_streak():
    from amaterasu.agent.browser_backend import DomOracleGuard
    g = DomOracleGuard(dead_streak=3)
    g.record(None); g.record(None)
    g.record({"global_set": False})                    # a real non-executing verdict
    assert not g.dead
    g.record(None); g.record(None)
    assert not g.dead                                  # streak reset; only 2 since
    g.record(None)
    assert g.dead


def test_dom_oracle_guard_passes_result_through():
    from amaterasu.agent.browser_backend import DomOracleGuard
    g = DomOracleGuard(dead_streak=3)
    r = {"global_set": True}
    assert g.record(r) is r                            # record returns its input


def test_open_cdp_backend_threads_call_timeout_to_default_live(monkeypatch, tmp_path):
    from amaterasu.agent import browser_backend as bb
    captured = {}

    class _SpyLive(_OwnableLive):
        def __init__(self, argv, *, call_timeout=None):
            super().__init__(argv, mode="ok")
            captured["call_timeout"] = call_timeout

    monkeypatch.setattr("amaterasu.agent.crawl.LiveBrowser", _SpyLive, raising=False)
    be = bb.open_cdp_backend("h.test", tmp_path, ["h.test"], call_timeout=25.0)
    assert captured["call_timeout"] == 25.0            # short cap, not CRAWL_TIMEOUT_S
    be.close()
