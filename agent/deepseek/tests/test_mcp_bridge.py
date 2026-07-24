from amaterasu.agent.deepseek.mcp_bridge import McpBridge, _resolve


class _FakeSession:
    """Stands in for a spawned MCP stdio server."""
    def __init__(self, argv):
        self.argv = argv
    def list_tools(self):
        return [{"name": "rag_search",
                 "description": "search",
                 "inputSchema": {"type": "object",
                                 "properties": {"q": {"type": "string"}},
                                 "required": ["q"]}}]
    def call_tool(self, tool, args):
        return f"CALLED {tool} {args.get('q')}"


def _registry():
    return {"mcpServers": {
        "rag": {"command": "python3", "args": ["-m", "amaterasu.rag.mcp_server"]},
        "burp": {"command": "java", "args": ["-jar", "${BURP_MCP_JAR}"]},
    }}


def test_namespaced_schema_from_stdio_server():
    b = McpBridge(_registry(), env={}, spawn=lambda argv, **kw: _FakeSession(argv))
    names = [s["function"]["name"] for s in b.schemas()]
    assert "mcp__rag__rag_search" in names


def test_resolve_corrects_server_segment_dropped_from_redundant_pair():
    """rag's own tool is named 'rag_search' (same prefix as its server 'rag'),
    so the fq name is the redundant 'mcp__rag__rag_search'. A model that drops
    the server segment says 'mcp__rag_search' instead — resolve() should map
    that back to the real fq name."""
    b = McpBridge(_registry(), env={}, spawn=lambda argv, **kw: _FakeSession(argv))
    assert b.resolve("mcp__rag_search") == "mcp__rag__rag_search"


def test_resolve_returns_none_for_already_valid_name():
    b = McpBridge(_registry(), env={}, spawn=lambda argv, **kw: _FakeSession(argv))
    assert b.resolve("mcp__rag__rag_search") is None


def test_resolve_returns_none_for_unrecognizable_name():
    b = McpBridge(_registry(), env={}, spawn=lambda argv, **kw: _FakeSession(argv))
    assert b.resolve("mcp__totally_made_up") is None


def test_missing_env_server_is_skipped_not_fatal():
    # BURP_MCP_JAR unset -> burp argv has an unresolved ${...} -> skipped.
    b = McpBridge(_registry(), env={}, spawn=lambda argv, **kw: _FakeSession(argv))
    assert all("burp" not in s["function"]["name"] for s in b.schemas())
    assert b.has("mcp__rag__rag_search")
    assert not b.has("mcp__burp__anything")


def test_call_dispatches_to_session():
    b = McpBridge(_registry(), env={}, spawn=lambda argv, **kw: _FakeSession(argv))
    assert b.call("mcp__rag__rag_search", {"q": "ssrf"}) == "CALLED rag_search ssrf"


def test_call_unknown_returns_error_string():
    b = McpBridge(_registry(), env={}, spawn=lambda argv, **kw: _FakeSession(argv))
    assert b.call("mcp__nope__x", {}).startswith("ERROR")


def test_spawn_failure_skips_server_not_fatal():
    """A spawn failure on one server must not be fatal; healthy servers still bridged."""
    def spawn(argv, **kw):
        # Fail if argv contains "hackerone" (via server.py pattern)
        if any("hackerone" in str(arg) or "server.py" in str(arg) for arg in argv):
            raise ConnectionRefusedError("boom")
        return _FakeSession(argv)

    reg = {"mcpServers": {
        "rag": {"command": "python3", "args": ["-m", "amaterasu.rag.mcp_server"]},
        "hackerone": {"command": "python3", "args": ["amaterasu/dependencies/mcp/hackerone-mcp/server.py"]},
    }}
    b = McpBridge(reg, env={}, spawn=spawn)
    assert b.has("mcp__rag__rag_search")        # healthy server bridged
    assert not any("hackerone" in s["function"]["name"] for s in b.schemas())  # failed one skipped


def test_resolve_default_substitution():
    """${X:-fallback} should use fallback when X is not in env."""
    assert _resolve("${X:-fallback}", {}) == "fallback"


import os
import threading
import time
import pytest
from amaterasu.agent.deepseek.mcp_bridge import McpStdioSession


class _StalledProc:
    """A fake Popen whose stdout never yields a line (blocks like a hung MCP server)."""
    def __init__(self):
        r, w = os.pipe()               # nothing is ever written to w
        self._w = w
        self.stdout = os.fdopen(r, "r")
        self.stdin = open(os.devnull, "w")
    def terminate(self): pass
    def wait(self, timeout=None): pass


def test_rpc_raises_on_stalled_server(monkeypatch):
    # Bypass __init__'s handshake: construct without spawning, inject the stalled proc.
    sess = McpStdioSession.__new__(McpStdioSession)
    sess._proc = _StalledProc()
    sess._id = 0
    sess._timeout = 0.2
    sess._lock = threading.Lock()
    sess._rbuf = b""
    t0 = time.monotonic()
    with pytest.raises(TimeoutError):
        sess._rpc("tools/call", {"name": "x", "arguments": {}})
    assert time.monotonic() - t0 < 2.0     # returned promptly, did not hang


class _ReadyProc:
    """A fake Popen whose stdout has a well-formed JSON-RPC response ready."""
    def __init__(self, rfd):
        self.stdout = os.fdopen(rfd, "r")
        self.stdin = open(os.devnull, "w")
    def terminate(self): pass
    def wait(self, timeout=None): pass


def test_rpc_returns_result_when_response_ready():
    """The _rpc read loop should parse and return a well-formed response immediately."""
    r, w = os.pipe()
    os.write(w, b'{"jsonrpc":"2.0","id":1,"result":{"ok":true}}\n')
    os.close(w)
    sess = McpStdioSession.__new__(McpStdioSession)
    sess._proc = _ReadyProc(r)
    sess._id = 0
    sess._timeout = 2.0
    sess._lock = threading.Lock()
    sess._rbuf = b""
    result = sess._rpc("tools/call", {"name": "x", "arguments": {}})
    assert result == {"ok": True}


def test_arsenal_server_gets_longer_call_timeout():
    """arsenal's own tools.yaml already sets nuclei's per-tool exec cap to 360s, but
    McpBridge used to spawn every server's session with the flat MCP_CALL_TIMEOUT
    (90s) — the outer JSON-RPC read severed the pipe long before that inner budget
    was reachable, then retried the guaranteed-identical timeout 2 more times
    (observed live: 273s wasted per nuclei/katana/arjun call). Each server's session
    must be spawned with a timeout matching its own tool's real needs."""
    from amaterasu.agent.config import MCP_CALL_TIMEOUT, ARSENAL_MCP_CALL_TIMEOUT
    captured = {}

    def spawn(argv, **kw):
        captured[argv[-1]] = kw.get("timeout")
        return _FakeSession(argv)

    reg = {"mcpServers": {
        "rag": {"command": "python3", "args": ["-m", "amaterasu.rag.mcp_server"]},
        "arsenal": {"command": "python3", "args": ["-m", "amaterasu.agent.mcp.arsenal_mcp_server"]},
    }}
    McpBridge(reg, env={}, spawn=spawn)
    assert captured["amaterasu.rag.mcp_server"] == MCP_CALL_TIMEOUT
    assert captured["amaterasu.agent.mcp.arsenal_mcp_server"] == ARSENAL_MCP_CALL_TIMEOUT
