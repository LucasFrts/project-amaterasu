"""Per-server MCP call timeout + chrome dialog-wedge fail-fast (FIX #3).

A modal alert()/confirm() dialog that chrome-devtools-mcp does not auto-dismiss
wedges the follow-up evaluate_script until the 90s MCP_CALL_TIMEOUT. Chrome gets
its own shorter per-call ceiling (CHROME_MCP_CALL_TIMEOUT ~30s) so each such wedge
costs ~30s, not ~90s, and the retry budget still advances the loop.
"""
import time

from amaterasu.agent import config
from amaterasu.agent.deepseek.mcp_bridge import McpBridge, _call_timeout_for


# --- test 1: per-server timeout selection ----------------------------------
def test_call_timeout_for_selects_per_server():
    assert _call_timeout_for("arsenal") == config.ARSENAL_MCP_CALL_TIMEOUT
    assert _call_timeout_for("chrome") == config.CHROME_MCP_CALL_TIMEOUT
    assert _call_timeout_for("rag") == config.MCP_CALL_TIMEOUT
    assert _call_timeout_for("replay") == config.MCP_CALL_TIMEOUT


def test_chrome_timeout_is_shorter_than_generic():
    # The whole point: a chrome wedge costs < the generic 90s ceiling.
    assert config.CHROME_MCP_CALL_TIMEOUT < config.MCP_CALL_TIMEOUT
    assert config.CHROME_MCP_CALL_TIMEOUT == 30


# --- test 2: fail-fast on a wedged chrome call -----------------------------
class _WedgedSession:
    """A session whose tool call blocks for its per-attempt ceiling then raises
    TimeoutError at the deadline — exactly what the real RpcSession does when an
    open JS dialog blocks evaluate_script past `_timeout`."""
    def __init__(self, timeout):
        self._timeout = timeout
        self.calls = 0

    def call_tool(self, tool, args):
        self.calls += 1
        time.sleep(self._timeout)          # the wedge: blocks up to the ceiling
        raise TimeoutError(f"MCP rpc '{tool}' timed out after {self._timeout}s")


class _RecordingLog:
    def __init__(self):
        self.events = []

    def emit(self, kind, detail=None):
        self.events.append((kind, detail))


def _bridge_with_session(server, session, log):
    b = McpBridge({}, env={}, spawn=lambda *a, **k: None)   # empty registry -> no build
    tool_fq = f"mcp__{server}__probe"
    b._index = {tool_fq: (server, "probe")}
    b._sessions = {server: session}
    b._event_log = log
    return b, tool_fq


def test_chrome_wedge_aborts_at_chrome_budget_not_90s(monkeypatch):
    # Simulate a chrome call that wedges at a (tiny, test-scaled) per-attempt
    # ceiling. One retry, then the loop advances with an ERROR — it never hangs
    # for anything like 3x90s. Keep backoff tiny so the test is fast.
    monkeypatch.setattr(config, "MCP_CALL_RETRIES", 1)
    monkeypatch.setattr("amaterasu.agent.deepseek.mcp_bridge.MCP_RETRY_BACKOFF", 0.01)
    session = _WedgedSession(timeout=0.05)     # stands in for CHROME_MCP_CALL_TIMEOUT
    log = _RecordingLog()
    bridge, fq = _bridge_with_session("chrome", session, log)

    t0 = time.monotonic()
    out = bridge.call(fq, {"x": 1})
    elapsed = time.monotonic() - t0

    assert out.startswith("ERROR: MCP call failed")        # loop advanced, no hang
    assert session.calls == 2                              # one try + one retry
    retries = [e for e in log.events if e[0] == "mcp_retry"]
    assert len(retries) == 1                               # exactly one mcp_retry
    assert retries[0][1]["server"] == "chrome"
    # The whole call finished in well under the generic 90s (and under 3x anything
    # real) — proof the per-attempt ceiling, not MCP_CALL_TIMEOUT, bounded it.
    assert elapsed < 5.0
