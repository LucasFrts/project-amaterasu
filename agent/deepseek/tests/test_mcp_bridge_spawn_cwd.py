"""Stage 5 D9/F15 — settles the cwd premise and pins the fix.

Claude Code spawns a project `.mcp.json`'s stdio MCP servers with cwd = the
"launch directory" (confirmed by string analysis of the installed `claude`
2.1.316 binary: the log line "stdio MCP server(s) spawned in the launch
directory" plus `set_cwd` re-dialling stdio servers "under the new project
root" when that directory changes — see the 2026-10-31 round-2 note in
docs/superpowers/plans/2026-10-24-mcp-import-rooting.md for the full probe).
That launch directory is this repo's root (where `.mcp.json` lives;
CLAUDE.md's own convention is to `cd` into the repo before running `claude`).

Before this fix, `McpBridge`'s own children (the autonomous/DeepSeek path)
inherited the ORCHESTRATOR's cwd — one level above the repo (the import
root) — because `McpStdioSession` passed no `cwd=` to `Popen` at all. A
single relative-path registry entry (`agent/mcp/launch.py`) cannot be
correct for both consumers unless both spawn with the same cwd. This test
pins the fix: every spawned session gets `cwd=<import_root>/amaterasu`
(the repo root), matching Claude Code's convention, so `agent/mcp/launch.py`
resolves identically under either launcher."""
import json
from pathlib import Path

from amaterasu.agent.deepseek.mcp_bridge import McpBridge
from amaterasu.agent.mcp.rooting import import_root

_REGISTRY = Path(__file__).resolve().parents[2] / "mcp" / "amaterasu-mcp.json"


class _FakeSession:
    SPAWNED: list = []

    def __init__(self, argv, *, timeout, env=None, cwd=None):
        self.argv = argv
        self.cwd = cwd
        _FakeSession.SPAWNED.append(self)

    def list_tools(self):
        return [{"name": "noop", "description": "", "inputSchema": {}}]

    def call_tool(self, tool, args):  # pragma: no cover - not exercised here
        return "ok"

    def close(self):
        pass


def test_every_server_spawns_with_cwd_at_the_repo_root():
    registry = json.loads(_REGISTRY.read_text())
    _FakeSession.SPAWNED = []
    McpBridge(registry, env={}, spawn=_FakeSession)
    assert _FakeSession.SPAWNED, "expected at least one server to spawn"
    expected = str(import_root() / "amaterasu")
    for s in _FakeSession.SPAWNED:
        assert s.cwd == expected, (
            f"server spawned with cwd={s.cwd!r}, expected {expected!r} "
            f"(argv={s.argv!r})"
        )


def test_a_stale_cross_checkout_import_root_env_does_not_change_the_spawn_cwd():
    """The stale-cross-checkout hazard, registry half: even with a leftover
    AMATERASU_IMPORT_ROOT pointing at a DIFFERENT worktree sitting in the
    inherited env, the cwd handed to every spawned child must still be
    THIS checkout's repo root — never the stale one. (The env-var half —
    `McpBridge.__init__` rooting its own resolution env before `_build`
    resolves any `${AMATERASU_IMPORT_ROOT}` token — is already pinned by
    `test_real_registry_through_bridge_with_import_root_absent_from_env` in
    `agent/tests/test_mcp_registry_rooting.py`; this test covers the half
    that matters now that the registry carries no such token at all: the
    spawn cwd itself must be immune too.)"""
    registry = json.loads(_REGISTRY.read_text())
    _FakeSession.SPAWNED = []
    stale_env = {"AMATERASU_IMPORT_ROOT": "/tmp/some-other-worktree/amaterasu"}
    McpBridge(registry, env=stale_env, spawn=_FakeSession)
    expected = str(import_root() / "amaterasu")
    assert _FakeSession.SPAWNED
    for s in _FakeSession.SPAWNED:
        assert s.cwd == expected, (
            f"stale AMATERASU_IMPORT_ROOT leaked into spawn cwd: {s.cwd!r}"
        )
