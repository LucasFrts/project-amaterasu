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

    def resolve(self, name):
        return None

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


def test_mcp_near_miss_name_is_auto_corrected_and_dispatched():
    """A collapsed/mistyped fq name that the bridge can unambiguously resolve
    (McpBridge.resolve) still gets dispatched — no wasted turn on 'unavailable'."""
    class _CorrectingBridge(_FakeBridge):
        def has(self, name):
            return name == "mcp__rag__rag_search"

        def resolve(self, name):
            return "mcp__rag__rag_search" if name == "mcp__rag_search" else None

    b = _CorrectingBridge()
    ex = ToolExecutor(_gate(), mcp_bridge=b, shell_exec=lambda c: "x")
    out = ex.execute("mcp__rag_search", {"query": "ssrf"})
    assert out == "RAG-RESULT"
    assert b.calls == [("mcp__rag__rag_search", {"query": "ssrf"})]


def test_mcp_near_miss_correction_recorded_in_telemetry():
    class _CorrectingBridge(_FakeBridge):
        def has(self, name):
            return name == "mcp__rag__rag_search"

        def resolve(self, name):
            return "mcp__rag__rag_search" if name == "mcp__rag_search" else None

    log = _RecLog()
    ex = ToolExecutor(_gate(), mcp_bridge=_CorrectingBridge(),
                      shell_exec=lambda c: "x", event_log=log)
    ex.execute("mcp__rag_search", {"query": "ssrf"})
    call_event = next(e for e in log.events if e["type"] == "tool_call")
    assert call_event["detail"]["tool"] == "mcp__rag_search"          # what the model said
    assert call_event["detail"]["corrected_to"] == "mcp__rag__rag_search"
    assert call_event["detail"]["ok"] is True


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


# ---------------------------------------------------------------------------
# Task 19: tool_call telemetry
# ---------------------------------------------------------------------------

class _RecLog:
    def __init__(self):
        self.events = []
        self._current_phase = "hunt"
        self._current_host = "api.x"

    def emit(self, type, *, host=None, phase=None, detail=None, parent=None):
        self.events.append({"type": type, "host": host, "phase": phase, "detail": detail or {}})
        return f"e{len(self.events)-1}"


def test_execute_emits_tool_call_event():
    from amaterasu.agent.deepseek.tools import ToolExecutor
    from amaterasu.agent.scope_gate import ScopeGate
    log = _RecLog()
    ex = ToolExecutor(ScopeGate(["x.com"], []), shell_exec=lambda c: "output-text", event_log=log)
    out = ex.execute("shell", {"command": "echo hi"})
    assert out == "output-text"
    calls = [e for e in log.events if e["type"] == "tool_call"]
    assert len(calls) == 1
    d = calls[0]["detail"]
    assert d["tool"] == "shell" and d["ok"] is True
    assert d["result_len"] == len("output-text")
    assert calls[0]["phase"] == "hunt" and calls[0]["host"] == "api.x"


def test_cap_observation_passes_short_through():
    from amaterasu.agent.deepseek.tools import cap_observation
    assert cap_observation("short text", cap_bytes=100) == "short text"
    assert cap_observation("", cap_bytes=100) == ""
    assert cap_observation(None, cap_bytes=100) == ""   # null-safe


def test_cap_observation_truncates_long_keeping_head_and_tail():
    from amaterasu.agent.deepseek.tools import cap_observation
    text = "H" * 1000 + "m" * 4000 + "T" * 1000
    out = cap_observation(text, cap_bytes=600, head=300, tail=200)
    assert len(out) < len(text)
    assert out.startswith("H" * 300)         # head preserved (curl status/headers live here)
    assert out.endswith("T" * 200)           # tail preserved
    assert "truncated" in out.lower()        # marker present
    assert str(len(text) - 300 - 200) in out  # exact cut byte-count reported


def test_execute_caps_large_shell_output_but_records_original_len():
    from amaterasu.agent.deepseek.tools import ToolExecutor
    from amaterasu.agent.scope_gate import ScopeGate
    big = "A" * 50000
    log = _RecLog()
    ex = ToolExecutor(ScopeGate(["x.com"], []), shell_exec=lambda c: big,
                      event_log=log, obs_cap_bytes=2048)
    out = ex.execute("shell", {"command": "curl http://x.com/"})
    assert len(out) < len(big)               # observation handed to the model is capped
    assert "truncated" in out.lower()
    d = [e for e in log.events if e["type"] == "tool_call"][0]["detail"]
    assert d["result_len"] == len(big)       # telemetry keeps the ORIGINAL size
    assert d["truncated"] is True


def test_execute_does_not_cap_small_output():
    from amaterasu.agent.deepseek.tools import ToolExecutor
    from amaterasu.agent.scope_gate import ScopeGate
    log = _RecLog()
    ex = ToolExecutor(ScopeGate(["x.com"], []), shell_exec=lambda c: "tiny",
                      event_log=log, obs_cap_bytes=2048)
    assert ex.execute("shell", {"command": "echo hi"}) == "tiny"
    d = [e for e in log.events if e["type"] == "tool_call"][0]["detail"]
    assert d["truncated"] is False


def test_execute_tool_call_marks_error_not_ok():
    from amaterasu.agent.deepseek.tools import ToolExecutor
    from amaterasu.agent.scope_gate import ScopeGate
    log = _RecLog()
    def boom(c): raise RuntimeError("nope")
    ex = ToolExecutor(ScopeGate(["x.com"], []), shell_exec=boom, event_log=log)
    ex.execute("shell", {"command": "echo hi"})   # catch-all turns it into an ERROR string
    d = [e for e in log.events if e["type"] == "tool_call"][0]["detail"]
    assert d["ok"] is False
