"""Task 2 — mcp_bridge must honor the registry's `env` block and root every
spawn (agent/mcp/rooting.ensure_import_root_env), on the DeepSeek bridge path.
Uses the existing spawn seam (McpBridge(registry, env=..., spawn=...)) —
never a real subprocess."""
from __future__ import annotations

import json
import os
from pathlib import Path

from amaterasu.agent.deepseek.mcp_bridge import McpBridge
from amaterasu.agent.mcp.rooting import import_root

_REGISTRY_PATH = (Path(__file__).resolve().parents[1] / "mcp"
                  / "amaterasu-mcp.json")


class _FakeSession:
    """Records the env it was spawned with; satisfies the spawn-seam surface."""
    def __init__(self, argv, *, timeout, env=None, cwd=None):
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
    def spawn(argv, *, timeout, env=None, cwd=None):
        s = _FakeSession(argv, timeout=timeout, env=env, cwd=cwd)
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


def test_real_registry_spawns_every_python_server_without_import_root_in_environ():
    """Regression for findings 1/3/5/7/8: the real registry's python servers all
    carry `"env": {"PYTHONPATH": "${AMATERASU_IMPORT_ROOT}"}` (and hackerone's argv
    has the same token). Nothing in the repo ever exports AMATERASU_IMPORT_ROOT or
    PYTHONPATH into the orchestrator's os.environ before McpBridge is constructed,
    so the bridge's OWN resolution env must self-root (McpBridge.__init__), not just
    each spawned child's — or `_resolve` sees an unresolvable ${AMATERASU_IMPORT_ROOT}
    and every one of these servers is skipped fail-closed, collapsing the bridge to
    just 'chrome'/'burp'. Without the __init__ rooting fix this fails with
    `missing = {'rag','hackerone','arsenal','replay','memory','capabilities','cve'}`."""
    registry = json.loads(_REGISTRY_PATH.read_text())
    python_servers = {name for name, cfg in registry["mcpServers"].items()
                       if cfg.get("command") == "python3"}
    assert python_servers, "registry has no python3 servers to assert against"

    sessions: dict = {}
    # env deliberately has neither AMATERASU_IMPORT_ROOT nor PYTHONPATH — the
    # normal case for a freshly-spawned orchestrator process.
    bare_env = {k: v for k, v in os.environ.items()
                if k not in ("AMATERASU_IMPORT_ROOT", "PYTHONPATH")}
    bridge = McpBridge(registry=registry, env=bare_env,
                       spawn=_spawn_factory(sessions))

    missing = python_servers - set(bridge._sessions)
    assert not missing, f"python servers never spawned: {missing}"

    root = str(import_root())
    for argv_key, session in list(sessions.items()):
        if argv_key == "last":
            continue
        pythonpath = session.env.get("PYTHONPATH", "")
        assert pythonpath.split(os.pathsep)[0] == root, (
            f"{argv_key}: PYTHONPATH[0] != import_root(): {pythonpath!r}")


def test_hackerone_argv_resolves_to_an_existing_server_file():
    """Hackerone's argv token is `${AMATERASU_IMPORT_ROOT}/amaterasu/dependencies/
    mcp/hackerone-mcp/server.py` — must resolve to a real file on disk once the
    bridge's resolution env is rooted."""
    registry = json.loads(_REGISTRY_PATH.read_text())
    sessions: dict = {}
    bare_env = {k: v for k, v in os.environ.items()
                if k not in ("AMATERASU_IMPORT_ROOT", "PYTHONPATH")}
    McpBridge(registry=registry, env=bare_env, spawn=_spawn_factory(sessions))

    hackerone_argv = next((argv for argv in sessions
                           if argv != "last" and "hackerone-mcp" in " ".join(argv)),
                          None)
    assert hackerone_argv is not None, "hackerone server was never spawned"
    script_path = hackerone_argv[-1]
    assert Path(script_path).is_file(), f"hackerone script does not exist: {script_path}"


def test_malformed_env_value_skips_only_that_server():
    """Regression for finding 6: a malformed registry `env` block (a JSON number,
    null, list, or a bare string instead of a dict) must skip only that one
    server, never raise out of McpBridge.__init__ and take every already-resolved
    sibling server down with it."""
    sessions: dict = {}
    registry = {"mcpServers": {
        "bad_number": {"command": "python3", "args": ["-m", "a"],
                       "env": {"PORT": 8080}},
        "bad_null": {"command": "python3", "args": ["-m", "b"],
                     "env": {"KEY": None}},
        "bad_list": {"command": "python3", "args": ["-m", "c"],
                     "env": ["FOO"]},
        "bad_string": {"command": "python3", "args": ["-m", "d"],
                       "env": "FOO=bar"},
        "healthy": {"command": "python3", "args": ["-m", "e"],
                    "env": {"FOO": "bar"}},
    }}
    bridge = McpBridge(registry=registry, env={}, spawn=_spawn_factory(sessions))
    assert "healthy" in bridge._sessions
    assert sessions["last"].env.get("FOO") == "bar"
    for bad in ("bad_number", "bad_null", "bad_list", "bad_string"):
        assert bad not in bridge._sessions
