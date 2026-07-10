"""BrowserBackend.set_cookies — injects the identity's cookies into that context's
browser via CDP (agent-browser path uses the session's CDP port; the chrome-devtools
fallback has no standalone port, so it is a safe no-op)."""
from amaterasu.agent import browser as B
from amaterasu.agent import browser_backend as bb


def test_agent_browser_backend_set_cookies_uses_session_port(monkeypatch):
    calls = {}
    monkeypatch.setattr(
        B, "cdp_set_cookies",
        lambda port, cookies, domain: calls.update(
            port=port, cookies=cookies, domain=domain) or len(cookies))

    class FakeSession:
        port = 9333

    be = bb.AgentBrowserBackend(FakeSession())
    n = be.set_cookies({"stripchat_com_sessionId": "SESS"}, ".stripchat.com")
    assert calls == {"port": 9333,
                     "cookies": {"stripchat_com_sessionId": "SESS"},
                     "domain": ".stripchat.com"}
    assert n == 1


def test_cdp_backend_set_cookies_is_noop():
    be = bb.CDPBackend(object())  # LiveBrowser stub; fallback path has no port
    assert be.set_cookies({"a": "1"}, ".x") == 0
