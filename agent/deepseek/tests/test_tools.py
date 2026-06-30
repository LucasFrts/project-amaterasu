from amaterasu.agent.scope_gate import ScopeGate
from amaterasu.agent.deepseek.tools import ToolExecutor


def _gate():
    return ScopeGate(["api.t.com"])


class _FakeBridge:
    """Fake MCP bridge for testing tool executor's MCP path."""
    def __init__(self):
        self.calls = []

    def has(self, name):
        return name == "mcp__rag__rag_search"

    def call(self, name, args):
        self.calls.append((name, args))
        return "RAG-RESULT"

    def schemas(self):
        return []


def test_schemas_include_shell():
    ex = ToolExecutor(_gate(), shell_exec=lambda c: "")
    names = [s["function"]["name"] for s in ex.schemas()]
    assert "shell" in names


def test_shell_runs_in_scope_command():
    ex = ToolExecutor(_gate(), shell_exec=lambda c: "RAN:" + c)
    out = ex.execute("shell", {"command": "curl https://api.t.com/x"})
    assert out == "RAN:curl https://api.t.com/x"


def test_execute_wraps_tool_exception_instead_of_crashing():
    # A tool that raises (e.g. non-utf8 decode crash) must become an error
    # string, not propagate up and kill the whole hunt (resilience regression).
    def boom(cmd):
        raise UnicodeDecodeError("utf-8", b"\xcf", 0, 1, "invalid")
    ex = ToolExecutor(_gate(), shell_exec=boom)
    out = ex.execute("shell", {"command": "curl https://api.t.com/x"})
    assert out.startswith("ERROR: tool 'shell' failed")
    assert "UnicodeDecodeError" in out


def test_shell_denies_out_of_scope_host_before_exec():
    calls = []
    ex = ToolExecutor(_gate(), shell_exec=lambda c: calls.append(c) or "RAN")
    out = ex.execute("shell", {"command": "curl https://evil.com/x"})
    assert out.startswith("DENIED")
    assert "evil.com" in out
    assert calls == []                      # never executed


def test_shell_denies_out_of_scope_host_header():
    ex = ToolExecutor(_gate(), shell_exec=lambda c: "RAN")
    out = ex.execute("shell",
                     {"command": 'curl -H "Host: evil.com" https://api.t.com/'})
    assert out.startswith("DENIED")


def test_unknown_tool_returns_error_not_exception():
    ex = ToolExecutor(_gate(), shell_exec=lambda c: "RAN")
    assert ex.execute("mcp__rag__rag_search", {"q": "x"}).startswith("ERROR")


def test_mcp_in_scope_dispatches_to_bridge():
    """MCP tool with in-scope args is dispatched to the bridge."""
    b = _FakeBridge()
    ex = ToolExecutor(_gate(), mcp_bridge=b, shell_exec=lambda c: "x")
    out = ex.execute("mcp__rag__rag_search", {"q": "ssrf on api.t.com"})
    assert out == "RAG-RESULT"
    assert b.calls == [("mcp__rag__rag_search", {"q": "ssrf on api.t.com"})]


def test_mcp_out_of_scope_args_denied_before_call():
    """MCP tool with out-of-scope args is denied before the bridge is called."""
    b = _FakeBridge()
    ex = ToolExecutor(_gate(), mcp_bridge=b, shell_exec=lambda c: "x")
    out = ex.execute("mcp__rag__rag_search", {"q": "hit https://evil.com/x"})
    assert out.startswith("DENIED")
    assert b.calls == []  # never dispatched


def test_mcp_unknown_tool_with_bridge_returns_error():
    """Unknown MCP tool is not dispatched even when bridge is available."""
    b = _FakeBridge()
    ex = ToolExecutor(_gate(), mcp_bridge=b, shell_exec=lambda c: "x")
    assert ex.execute("mcp__nope__x", {}).startswith("ERROR")


def test_shell_denies_bare_out_of_scope_host():
    calls = []
    ex = ToolExecutor(_gate(), shell_exec=lambda c: calls.append(c) or "RAN")
    out = ex.execute("shell", {"command": "curl evil.com/x"})    # NO scheme
    assert out.startswith("DENIED")
    assert "evil.com" in out
    assert calls == []                                            # never executed


def test_shell_denies_bare_out_of_scope_ip():
    ex = ToolExecutor(_gate(), shell_exec=lambda c: "RAN")
    assert ex.execute("shell", {"command": "nc 10.0.0.1 4444"}).startswith("DENIED")


def test_shell_allows_bare_in_scope_host():
    ex = ToolExecutor(_gate(), shell_exec=lambda c: "RAN:" + c)
    assert ex.execute("shell", {"command": "curl api.t.com/x"}) == "RAN:curl api.t.com/x"
