"""The agent-facing chrome MCP (mcp__chrome__*) MUST egress through the proxy and
disable WebRTC — the host has NO VPN, so a raw chrome-devtools-mcp would leak the
real host IP to the target. Regression guard for the 2026-07-08 live-run IP leak.
"""
import json
from pathlib import Path

BUNDLE = Path(__file__).resolve().parents[1] / "mcp" / "amaterasu-mcp.json"


def _chrome_args():
    cfg = json.loads(BUNDLE.read_text())
    return cfg["mcpServers"]["chrome"]["args"]


def test_chrome_mcp_routes_through_proxy():
    args = _chrome_args()
    assert any(a.startswith("--proxyServer=") for a in args), (
        "chrome MCP must set --proxyServer (host has no VPN — else real IP leaks)")


def test_chrome_mcp_disables_webrtc_udp_leak():
    args = " ".join(_chrome_args())
    assert "force-webrtc-ip-handling-policy=disable_non_proxied_udp" in args
    assert "WebRtcHideLocalIpsWithMdns" in args


def test_chrome_mcp_headless():
    assert "--headless" in _chrome_args()
