"""Change 4: mcp__chrome__* must be reachable from the default (hybrid/deepseek) hunt
tool-bridge, and the chrome server must still be spawned with its registry-enforced
egress/proxy + WebRTC-off flags (no bare-IP chrome)."""
import json
from pathlib import Path

from amaterasu.agent.deepseek.mcp_bridge import McpBridge
from amaterasu.agent.provider import DEFAULT_ALLOWED

REGISTRY = Path(__file__).resolve().parents[1] / "mcp" / "amaterasu-mcp.json"


class _FakeSession:
    def __init__(self, argv, spawned):
        spawned.append(list(argv))

    def list_tools(self):
        return [{"name": "navigate_page"}, {"name": "evaluate_script"}]

    def call(self, *a, **k):  # pragma: no cover - not exercised here
        raise AssertionError("no tool call expected in this test")

    def close(self):
        pass


def _bridge_with_chrome():
    spawned: list[list[str]] = []
    registry = json.loads(REGISTRY.read_text())
    bridge = McpBridge(registry, allowed_tools=list(DEFAULT_ALLOWED),
                       spawn=lambda argv, **kw: _FakeSession(argv, spawned))
    return bridge, spawned


def test_chrome_tools_exposed_to_default_hunt_bridge():
    bridge, _ = _bridge_with_chrome()
    names = {s["function"]["name"] for s in bridge._schemas}
    assert "mcp__chrome__navigate_page" in names
    assert "mcp__chrome__evaluate_script" in names


def test_chrome_server_spawned_with_proxy_and_webrtc_off():
    _, spawned = _bridge_with_chrome()
    chrome_argvs = [a for a in spawned if any("chrome-devtools-mcp" in x for x in a)]
    assert chrome_argvs, "chrome MCP server was not spawned"
    argv = " ".join(chrome_argvs[0])
    assert "--proxyServer=" in argv
    assert "force-webrtc-ip-handling-policy=disable_non_proxied_udp" in argv
    assert "WebRtcHideLocalIpsWithMdns" in argv
