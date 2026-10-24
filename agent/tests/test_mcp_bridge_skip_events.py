"""Regression for review finding 1 (Task 3 round 2): a skipped MCP server used
to leave no trace anywhere in events.jsonl/cost_report/the TUI health view --
only a stdlib `_log.warning` the repo configures no handler for. McpBridge now
emits `mcp_server_skipped` (server + reason) from each of `_build`'s skip
paths, and a `human_needed` critical alarm when `allowed_tools` explicitly
lists `mcp__arsenal__*` patterns but no arsenal session got built (a
combination the review called "never a legitimate configuration").

Every test here fails red against the pre-fix `McpBridge` (no `_emit_skip`,
no `_alarm_if_arsenal_required_but_absent`)."""
from __future__ import annotations

from amaterasu.agent.deepseek.mcp_bridge import McpBridge


class _FakeSession:
    def __init__(self, argv, *, timeout, env=None):
        self.argv = argv
        self.env = env or {}

    def list_tools(self):
        return [{"name": "noop", "description": "", "inputSchema": {}}]

    def call_tool(self, tool, args):
        return "ok"

    def close(self):
        pass


class _ExplodingSession:
    """Spawns fine but list_tools() raises -- exercises the 'spawn-failed'
    skip path (the except Exception branch in McpBridge._build)."""
    def __init__(self, argv, *, timeout, env=None):
        pass

    def list_tools(self):
        raise RuntimeError("boom")

    def close(self):
        pass


class _FakeEventLog:
    def __init__(self):
        self.events: list[tuple[str, dict]] = []

    def emit(self, kind, **kw):
        self.events.append((kind, kw))


def _skipped(elog, server=None):
    rows = [kw.get("detail", {}) for kind, kw in elog.events
            if kind == "mcp_server_skipped"]
    if server is None:
        return rows
    return [d for d in rows if d.get("server") == server]


def test_filtered_server_emits_mcp_server_skipped_with_reason_filtered():
    """allowed_tools excludes 'rag' entirely -> _server_allowed is False ->
    the very first continue in _build must still leave a trace."""
    elog = _FakeEventLog()
    registry = {"mcpServers": {
        "rag": {"command": "python3", "args": ["-m", "x"]},
    }}
    McpBridge(registry=registry, env={}, spawn=_FakeSession,
              allowed_tools=["mcp__other__*"], event_log=elog)
    hits = _skipped(elog, "rag")
    assert len(hits) == 1
    assert hits[0]["reason"] == "filtered"


def test_unresolved_command_emits_mcp_server_skipped():
    elog = _FakeEventLog()
    registry = {"mcpServers": {
        "cve": {"command": "python3", "args": ["${MISSING_VAR}"]},
    }}
    McpBridge(registry=registry, env={}, spawn=_FakeSession, event_log=elog)
    hits = _skipped(elog, "cve")
    assert len(hits) == 1
    assert hits[0]["reason"] == "unresolved-command"


def test_malformed_env_block_emits_mcp_server_skipped():
    elog = _FakeEventLog()
    registry = {"mcpServers": {
        "cve": {"command": "python3", "args": ["-m", "a"], "env": ["FOO"]},
        "healthy": {"command": "python3", "args": ["-m", "b"],
                    "env": {"FOO": "bar"}},
    }}
    bridge = McpBridge(registry=registry, env={}, spawn=_FakeSession, event_log=elog)
    assert "healthy" in bridge._sessions
    hits = _skipped(elog, "cve")
    assert len(hits) == 1
    assert hits[0]["reason"] == "malformed-env"


def test_unresolved_env_var_emits_mcp_server_skipped():
    elog = _FakeEventLog()
    registry = {"mcpServers": {
        "cve": {"command": "python3", "args": ["-m", "a"],
                "env": {"KEY": "${MISSING_VAR}"}},
    }}
    McpBridge(registry=registry, env={}, spawn=_FakeSession, event_log=elog)
    hits = _skipped(elog, "cve")
    assert len(hits) == 1
    assert hits[0]["reason"] == "unresolved-env"


def test_spawn_failed_emits_mcp_server_skipped():
    elog = _FakeEventLog()
    registry = {"mcpServers": {
        "arsenal": {"command": "python3", "args": ["-m", "a"]},
    }}
    McpBridge(registry=registry, env={}, spawn=_ExplodingSession, event_log=elog)
    hits = _skipped(elog, "arsenal")
    assert len(hits) == 1
    assert hits[0]["reason"] == "spawn-failed"
    assert "boom" in hits[0]["exc"]


def test_no_event_log_does_not_raise_on_any_skip_path():
    """event_log=None (the default in several non-TUI call sites) must never
    crash __init__ -- every skip site's emit is best-effort."""
    registry = {"mcpServers": {
        "rag": {"command": "python3", "args": ["${MISSING}"]},
    }}
    McpBridge(registry=registry, env={}, spawn=_FakeSession, event_log=None)


def test_arsenal_absent_but_required_by_allowed_tools_raises_human_needed_alarm():
    """allowed_tools explicitly lists mcp__arsenal__* patterns, but the
    registry has no 'arsenal' entry at all -> arsenal can never be built ->
    this must raise a critical human_needed alarm, not silently proceed."""
    elog = _FakeEventLog()
    registry = {"mcpServers": {
        "rag": {"command": "python3", "args": ["-m", "x"]},
    }}
    McpBridge(registry=registry, env={}, spawn=_FakeSession,
              allowed_tools=["mcp__arsenal__sqlmap", "mcp__rag__*"],
              event_log=elog)
    alarms = [kw.get("detail", {}) for kind, kw in elog.events
              if kind == "human_needed"]
    assert len(alarms) == 1
    assert alarms[0]["severity"] == "critical"
    assert alarms[0]["reason"] == "arsenal_mcp_required_but_absent"


def test_arsenal_absent_but_unrestricted_allowed_tools_raises_no_alarm():
    """allowed_tools=None (unrestricted) + arsenal missing from the registry
    is an ordinary registry shape (e.g. a synthetic test registry), not the
    'explicitly required yet absent' misconfiguration -- must not alarm."""
    elog = _FakeEventLog()
    registry = {"mcpServers": {
        "rag": {"command": "python3", "args": ["-m", "x"]},
    }}
    McpBridge(registry=registry, env={}, spawn=_FakeSession,
              allowed_tools=None, event_log=elog)
    alarms = [kind for kind, kw in elog.events if kind == "human_needed"]
    assert alarms == []


def test_arsenal_present_raises_no_alarm_even_when_required():
    elog = _FakeEventLog()
    registry = {"mcpServers": {
        "arsenal": {"command": "python3", "args": ["-m", "x"]},
    }}
    McpBridge(registry=registry, env={}, spawn=_FakeSession,
              allowed_tools=["mcp__arsenal__sqlmap"], event_log=elog)
    alarms = [kind for kind, kw in elog.events if kind == "human_needed"]
    assert alarms == []
