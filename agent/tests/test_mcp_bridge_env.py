"""Task 2 — mcp_bridge must honor the registry's `env` block and root every
spawn (agent/mcp/rooting.ensure_import_root_env), on the DeepSeek bridge path.
Uses the existing spawn seam (McpBridge(registry, env=..., spawn=...)) —
never a real subprocess."""
from __future__ import annotations

from amaterasu.agent.deepseek.mcp_bridge import McpBridge
from amaterasu.agent.mcp.rooting import import_root


class _FakeSession:
    """Records the env it was spawned with; satisfies the spawn-seam surface."""
    def __init__(self, argv, *, timeout, env=None):
        self.argv = argv
        self.timeout = timeout
        self.env = env or {}

    def list_tools(self):
        return [{"name": "noop", "description": "", "inputSchema": {}}]

    def call_tool(self, tool, args):
        return "ok"

    def close(self):
        pass


def _spawn_factory(sessions: dict):
    """Returns a spawn callable that stashes each constructed _FakeSession into
    `sessions` keyed by argv[0]+argv[-1] (unique enough for these tiny registries)
    so the test can inspect the env it actually received."""
    def spawn(argv, *, timeout, env=None):
        s = _FakeSession(argv, timeout=timeout, env=env)
        sessions.setdefault("last", s)
        sessions[tuple(argv)] = s
        return s
    return spawn


def test_registry_env_block_reaches_the_spawned_process():
    sessions: dict = {}
    registry = {"mcpServers": {"x": {"command": "python3", "args": ["-m", "x"],
                                     "env": {"FOO": "bar"}}}}
    McpBridge(registry=registry, env={}, spawn=_spawn_factory(sessions))
    assert sessions["last"].env.get("FOO") == "bar"


def test_env_value_var_resolution_with_default_semantics():
    sessions: dict = {}
    registry = {"mcpServers": {"x": {"command": "python3", "args": ["-m", "x"],
                                     "env": {"KEY": "${NVD_API_KEY:-nokey}"}}}}
    McpBridge(registry=registry, env={}, spawn=_spawn_factory(sessions))
    assert sessions["last"].env.get("KEY") == "nokey"

    sessions2: dict = {}
    McpBridge(registry=registry, env={"NVD_API_KEY": "real-key"},
              spawn=_spawn_factory(sessions2))
    assert sessions2["last"].env.get("KEY") == "real-key"


def test_unresolved_env_value_skips_the_server_fail_closed():
    sessions: dict = {}
    registry = {"mcpServers": {"x": {"command": "python3", "args": ["-m", "x"],
                                     "env": {"KEY": "${NO_DEFAULT_NO_ENV}"}}}}
    b = McpBridge(registry=registry, env={}, spawn=_spawn_factory(sessions))
    assert "x" not in b._sessions
    assert sessions == {}


def test_every_spawn_carries_the_import_root_even_with_no_env_block():
    sessions: dict = {}
    registry = {"mcpServers": {"y": {"command": "python3", "args": ["-m", "y"]}}}
    McpBridge(registry=registry, env={}, spawn=_spawn_factory(sessions))
    env = sessions["last"].env
    assert env.get("AMATERASU_IMPORT_ROOT") == str(import_root())
    assert env.get("PYTHONPATH", "").startswith(str(import_root()))


def test_registry_env_wins_over_inherited_but_rooting_still_applies():
    sessions: dict = {}
    registry = {"mcpServers": {"z": {"command": "python3", "args": ["-m", "z"],
                                     "env": {"SAME": "from-registry"}}}}
    McpBridge(registry=registry, env={"SAME": "from-inherited"},
              spawn=_spawn_factory(sessions))
    env = sessions["last"].env
    assert env.get("SAME") == "from-registry"
    assert env.get("AMATERASU_IMPORT_ROOT") == str(import_root())
    assert env.get("PYTHONPATH", "").startswith(str(import_root()))
