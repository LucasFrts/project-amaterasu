"""Finish task 1 (docs/superpowers/plans/.../redesign-mcproot.md "Rooting
proof" / Task 12 blocking-2 re-adjudication): `_make_provider`
(`orchestrator.py:4312`) builds the DeepSeek bridge -- and, pre-fix, its
pool's initial sessions -- BEFORE `orchestrator.run()` exports
`AMATERASU_EVENTS_FILE`/`AMATERASU_APEX_DIR` (`:1570-1571`) and
`AMATERASU_RUN_ID` (`:1577`). A bridge built without an explicit `env` (the
real production path, `_env_is_live=True`) must still hand the FIRST real
MCP child spawn an env carrying all three -- not just a later respawn.

These tests construct the bridge the way `_make_provider` does (no explicit
`env`, so `_env_is_live` is True and `_env_fn` re-reads `os.environ` live at
spawn time), set the three vars on `os.environ` only AFTER construction (the
same order `run()` uses), and then make one real tool call -- the earliest
point a real hunt turn can reach a server. The FIRST child env captured must
carry all three."""
import os

import pytest

from amaterasu.agent.deepseek.mcp_bridge import McpBridge


class _FakeSession:
    def __init__(self, argv, **kw):
        self.argv = argv
        self.env = kw.get("env")
    def list_tools(self):
        return [{"name": "run", "description": "run", "inputSchema": {}}]
    def call_tool(self, tool, args):
        return f"ok:{tool}"
    def close(self):
        pass


_VARS = ("AMATERASU_EVENTS_FILE", "AMATERASU_APEX_DIR", "AMATERASU_RUN_ID")


@pytest.fixture(autouse=True)
def _clean_run_identity_env(monkeypatch):
    for v in _VARS:
        monkeypatch.delenv(v, raising=False)


def test_first_real_spawn_env_carries_run_identity_exported_after_construction(monkeypatch):
    """Build the bridge with the three vars UNSET (mirrors _make_provider's
    position, before run() exports them), export them afterward (mirrors
    run()'s own export order), then make the FIRST real tool call. That
    call's spawn -- the one serving the whole rest of the run -- must see
    all three; under the old eager-fill pool it never would have."""
    captured: list[dict] = []

    def spawn(argv, **kw):
        captured.append(kw.get("env") or {})
        return _FakeSession(argv, **kw)

    reg = {"mcpServers": {
        "memory": {"command": "python3", "args": ["-m", "amaterasu.agent.mcp.memory_mcp_server"]},
    }}

    # _make_provider's position: env unset at construction time.
    b = McpBridge(reg, spawn=spawn)  # env=None -> _env_is_live=True (production path)

    # The one build-time probe spawn (tool discovery) must NOT have the vars --
    # they are genuinely not exported yet at this point in a real run.
    assert len(captured) == 1
    for v in _VARS:
        assert v not in captured[0]

    # run()'s own export order, happening strictly after the bridge is built.
    monkeypatch.setenv("AMATERASU_EVENTS_FILE", "/tmp/x/events.jsonl")
    monkeypatch.setenv("AMATERASU_APEX_DIR", "/tmp/x")
    monkeypatch.setenv("AMATERASU_RUN_ID", "run-123")

    # First real tool call of the run -> first REAL pool member spawn.
    assert b.call("mcp__memory__run", {}) == "ok:run"

    assert len(captured) == 2, "expected exactly one additional (real, lazy) spawn"
    first_real_child_env = captured[1]
    for v in _VARS:
        assert first_real_child_env.get(v) == os.environ[v], (
            f"first real MCP child spawn is missing {v} -- lazy pool fill regressed")


def test_bridge_whose_tools_are_never_called_spawns_no_long_lived_session():
    """Regression guard for the lazy-fill change itself: a server that the
    run never actually calls must not have a real pool member spawned (and
    therefore no process held open) just because the bridge was built."""
    spawned = {"n": 0}
    closed = {"n": 0}

    class _S(_FakeSession):
        def __init__(self, argv, **kw):
            super().__init__(argv, **kw)
            spawned["n"] += 1
        def close(self):
            closed["n"] += 1

    reg = {"mcpServers": {
        "replay": {"command": "python3", "args": ["-m", "amaterasu.agent.mcp.replay_mcp_server"]},
    }}
    b = McpBridge(reg, spawn=lambda argv, **kw: _S(argv, **kw))

    # Build-time tool discovery spawns exactly one DISPOSABLE probe, and
    # closes it -- no long-lived session remains.
    assert spawned["n"] == 1
    assert closed["n"] == 1
    assert b.has("mcp__replay__run")
