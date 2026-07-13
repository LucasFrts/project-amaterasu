from amaterasu.agent.deepseek.mcp_bridge import McpBridge, _server_allowed, _tool_allowed


class _FakeSession:
    def __init__(self, argv, **kw):
        self.argv = argv
        self.closed = False
    def list_tools(self):
        # server name is argv[0] here for the fake
        return [{"name": "send_http1_request"}, {"name": "get_proxy_http_history"}]
    def close(self): self.closed = True


def _reg():
    return {"mcpServers": {
        "burp": {"command": "burp", "args": []},
        "chrome": {"command": "chrome", "args": []},
    }}


def test_server_allowed_prefix_and_wildcard():
    assert _server_allowed("burp", ["mcp__burp__send_http1_request"]) is True
    assert _server_allowed("burp", ["mcp__chrome__*"]) is False
    assert _server_allowed("chrome", ["mcp__chrome__*"]) is True


def test_tool_allowed_exact_and_wildcard():
    assert _tool_allowed("mcp__chrome__navigate", ["mcp__chrome__*"]) is True
    assert _tool_allowed("mcp__replay__replay", ["mcp__replay__replay"]) is True
    assert _tool_allowed("mcp__burp__send_http1_request", ["mcp__chrome__*"]) is False


def test_burp_not_spawned_when_filtered_out():
    spawned = []
    def spawn(argv, **kw):
        spawned.append(argv[0]); return _FakeSession(argv, **kw)
    # allowed has chrome only -> burp server must never spawn
    b = McpBridge(_reg(), spawn=spawn, allowed_tools=["mcp__chrome__*"])
    assert "burp" not in spawned
    assert "chrome" in spawned
    assert not b.has("mcp__burp__send_http1_request")


def test_none_filter_builds_all():
    spawned = []
    def spawn(argv, **kw):
        spawned.append(argv[0]); return _FakeSession(argv, **kw)
    McpBridge(_reg(), spawn=spawn, allowed_tools=None)
    assert set(spawned) == {"burp", "chrome"}
