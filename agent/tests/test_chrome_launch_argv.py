"""Tests for chrome_launch_argv: native google-chrome argv that opens a CDP port
for agent-browser to attach over --cdp (Task 1 spike: chrome-devtools-mcp's own
argv lazy-launches Chrome only on its first MCP tool call and never opens a
standalone CDP port, so this is a separate builder that spawns real Chrome)."""
from __future__ import annotations

from amaterasu.agent.browser import CHROME_BIN, BROWSER_PROXY_URL, chrome_launch_argv
from amaterasu.arsenal.egress.config import HAPROXY_PINNED_PORT


def test_chrome_launch_argv_headless_has_proxy_webrtc_cdp_port(tmp_path):
    argv = chrome_launch_argv("t.com", tmp_path / "t.com", ["t.com"],
                              headless=True, remote_debug_port=9333)
    assert argv[0] == CHROME_BIN
    assert f"--proxy-server={BROWSER_PROXY_URL}" in argv
    # The PINNED egress front, not the rotating pool: this browser solves the
    # Cloudflare challenge and the cf_clearance it earns is bound to the exit IP.
    assert BROWSER_PROXY_URL == f"http://127.0.0.1:{HAPROXY_PINNED_PORT}"
    assert "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in argv
    assert "--disable-features=WebRtcHideLocalIpsWithMdns" in argv
    assert "--remote-debugging-port=9333" in argv
    assert "--headless=new" in argv
    user_data = next((a for a in argv if a.startswith("--user-data-dir=")), None)
    assert user_data is not None
    value = user_data.split("=", 1)[1]
    assert str(tmp_path / "t.com") in value


def test_chrome_launch_argv_headful_omits_headless_flag(tmp_path):
    argv = chrome_launch_argv("t.com", tmp_path / "t.com", ["t.com"],
                              headless=False, remote_debug_port=9334)
    assert "--headless=new" not in argv
