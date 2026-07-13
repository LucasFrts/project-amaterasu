import amaterasu.agent.deepseek.mcp_bridge as mb


class _Emit:
    def __init__(self): self.events = []
    def emit(self, kind, **kw): self.events.append((kind, kw))


def _bridge_with(session, monkeypatch, event_log=None):
    monkeypatch.setattr(mb.time, "sleep", lambda *_: None)   # no real backoff wait
    b = mb.McpBridge.__new__(mb.McpBridge)
    b._allowed = None
    b._event_log = event_log
    b._sessions = {"x": session}
    b._index = {"mcp__x__t": ("x", "t")}
    return b


def test_retries_then_succeeds(monkeypatch):
    calls = {"n": 0}
    class S:
        def call_tool(self, tool, args):
            calls["n"] += 1
            if calls["n"] < 2:
                raise TimeoutError("slow")
            return "OK"
    emit = _Emit()
    b = _bridge_with(S(), monkeypatch, emit)
    assert b.call("mcp__x__t", {}) == "OK"
    assert calls["n"] == 2
    assert any(k == "mcp_retry" for k, _ in emit.events)


def test_retries_exhausted_soft_error(monkeypatch):
    class S:
        def call_tool(self, tool, args): raise TimeoutError("always slow")
    b = _bridge_with(S(), monkeypatch)
    out = b.call("mcp__x__t", {})
    assert out.startswith("ERROR: MCP call failed")


def test_non_transient_error_fails_fast(monkeypatch):
    # A deterministic (non-transient) error is NOT retried — one attempt, soft error,
    # no mcp_retry (avoids re-issuing a possibly-mutating call for nothing).
    calls = {"n": 0}
    class S:
        def call_tool(self, tool, args):
            calls["n"] += 1
            raise ValueError("bad args")
    emit = _Emit()
    b = _bridge_with(S(), monkeypatch, emit)
    out = b.call("mcp__x__t", {})
    assert out.startswith("ERROR: MCP call failed")
    assert calls["n"] == 1
    assert not any(k == "mcp_retry" for k, _ in emit.events)
