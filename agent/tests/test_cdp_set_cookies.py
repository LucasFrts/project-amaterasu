"""Unit tests for CDP cookie injection (auth_hunt browser transport — bridges the
AuthContext JSON cookie jar into the per-identity browser context so the liveness
probe + sweep read logged-in). Seam-injected: no live browser/websocket."""
from amaterasu.agent import browser as B


def test_cdp_set_cookies_builds_storage_setcookies():
    sent = {}

    def resolve(port):
        sent["port"] = port
        return "ws://x/dev"

    def send(ws_url, payload):
        sent["ws"] = ws_url
        sent["payload"] = payload

    n = B.cdp_set_cookies(
        9222,
        {"stripchat_com_sessionId": "SESS-A", "other": "z", "": "skip", "empty": ""},
        ".stripchat.com",
        resolve_ws_fn=resolve, send_fn=send)

    assert n == 2  # empty-name and empty-value dropped
    assert sent["port"] == 9222
    assert sent["ws"] == "ws://x/dev"
    p = sent["payload"]
    assert p["method"] == "Storage.setCookies"
    ck = p["params"]["cookies"]
    assert {"name": "stripchat_com_sessionId", "value": "SESS-A",
            "domain": ".stripchat.com", "path": "/"} in ck
    assert all(c["name"] and c["value"] for c in ck)


def test_cdp_set_cookies_empty_is_noop():
    calls = []
    B.cdp_set_cookies(9222, {}, ".x",
                      resolve_ws_fn=lambda p: calls.append("r") or "ws",
                      send_fn=lambda *a: calls.append("s"))
    assert calls == []  # never touches the browser when there is nothing to set
