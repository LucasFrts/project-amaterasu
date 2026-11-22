from amaterasu.agent import session as S


def _ctx(**kw):
    base = {"name": "userA", "origin_apex": "t.com",
            "cookies": {"sid": "abc"}, "headers": {}}
    base.update(kw)
    return base


def test_probe_url_default_and_override():
    assert S.probe_url(_ctx()) == "https://t.com/"
    assert S.probe_url(_ctx(probe_url="https://t.com/account")) == "https://t.com/account"


def test_looks_logged_out():
    assert S._looks_logged_out("<h1>Please Log In</h1>")
    assert S._looks_logged_out("SIGN IN to continue")
    assert not S._looks_logged_out("<h1>Welcome back, userA</h1>")


def test_session_probe_live_and_stale():
    live = S.session_probe(_ctx(), lambda url, headers: (200, "Welcome back userA"))
    assert live is True
    logged_out = S.session_probe(_ctx(), lambda url, headers: (200, "Please log in"))
    assert logged_out is False
    non200 = S.session_probe(_ctx(), lambda url, headers: (403, "denied"))
    assert non200 is False


def test_session_probe_swallows_exceptions():
    def boom(url, headers):
        raise RuntimeError("network down")
    assert S.session_probe(_ctx(), boom) is False


def test_doctor_cli_reports(tmp_path, capsys, monkeypatch):
    d = tmp_path / "t.com"
    S.save(d, _ctx())
    monkeypatch.setattr(S, "TARGETS_DIR", tmp_path)
    monkeypatch.setattr(S, "_default_runner", lambda: (lambda url, headers: (200, "Welcome back")))
    rc = S.main(["doctor", "t.com"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "userA" in out and "LIVE" in out


def test_live_marker_overrides_login_word_heuristic():
    """An SPA shell ships the word "login" in its markup whether or not the
    visitor is authenticated, so the marker heuristic alone reports every live
    session as STALE. A ctx that names a `live_marker` is judged on that marker
    only."""
    ctx = _ctx(probe_url="https://t.com/api/config", live_marker='"username":"userA"')
    live = S.session_probe(
        ctx, lambda url, headers: (200, '{"user":{"username":"userA"},"loginUrl":"/login"}'))
    assert live is True
    stale = S.session_probe(
        ctx, lambda url, headers: (200, '{"user":null,"loginUrl":"/login"}'))
    assert stale is False


def test_live_marker_still_requires_200():
    ctx = _ctx(live_marker="userA")
    assert S.session_probe(ctx, lambda url, headers: (403, "userA")) is False


def test_default_runner_routes_through_egress_proxy(monkeypatch):
    """The doctor CLI probes a real target. The host runs no VPN, so the probe
    must go through the egress proxy or it leaks the operator's real IP."""
    seen = {}

    class _Resp:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def getcode(self): return 200
        def read(self, n=None): return b"ok"

    class _Opener:
        def open(self, req, timeout=None):
            seen["url"] = req.full_url
            return _Resp()

    def fake_build_opener(*handlers):
        seen["handlers"] = handlers
        return _Opener()

    monkeypatch.setattr(S.urllib.request, "build_opener", fake_build_opener)
    status, body = S._default_runner()("https://t.com/", ["Cookie: a=b"])
    assert status == 200
    proxies = [h for h in seen["handlers"] if isinstance(h, S.urllib.request.ProxyHandler)]
    assert proxies, "no ProxyHandler installed — probe would leave via the real IP"
    assert "8888" in str(proxies[0].proxies)


def test_default_runner_sends_browser_headers(monkeypatch):
    """A bare urllib User-Agent is refused (403) by a bot-managed edge, which the
    doctor would then read as STALE. The probe presents as a browser, and the
    caller's own headers still win."""
    seen = {}

    class _Resp:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def getcode(self): return 200
        def read(self, n=None): return b"ok"

    class _Opener:
        def open(self, req, timeout=None):
            seen["headers"] = dict(req.header_items())
            return _Resp()

    run = S._default_runner()
    # monkeypatch (not a bare module reassignment) so the fake build_opener is
    # RESTORED after this test -- a leaked global previously polluted every later
    # test that builds a real urllib opener (e.g. the well-known seeder's).
    monkeypatch.setattr(S.urllib.request, "build_opener", lambda *a: _Opener())
    run("https://t.com/", ["Cookie: a=b", "User-Agent: custom-agent"])
    hdrs = {k.lower(): v for k, v in seen["headers"].items()}
    assert "mozilla" in hdrs.get("user-agent", "").lower() or hdrs["user-agent"] == "custom-agent"
    assert hdrs["user-agent"] == "custom-agent", "explicit caller header must win"
    assert hdrs.get("cookie") == "a=b"
    run2 = S._default_runner()
    run2("https://t.com/", ["Cookie: a=b"])
    hdrs2 = {k.lower(): v for k, v in seen["headers"].items()}
    assert "mozilla" in hdrs2.get("user-agent", "").lower()
    assert "accept-language" in hdrs2
