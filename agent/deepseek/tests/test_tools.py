from amaterasu.agent.scope_gate import ScopeGate
from amaterasu.agent.deepseek.tools import ToolExecutor


def _gate():
    return ScopeGate(["api.t.com"])


def test_schemas_include_shell():
    ex = ToolExecutor(_gate(), shell_exec=lambda c: "")
    names = [s["function"]["name"] for s in ex.schemas()]
    assert "shell" in names


def test_shell_runs_in_scope_command():
    ex = ToolExecutor(_gate(), shell_exec=lambda c: "RAN:" + c)
    out = ex.execute("shell", {"command": "curl https://api.t.com/x"})
    assert out == "RAN:curl https://api.t.com/x"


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
