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
