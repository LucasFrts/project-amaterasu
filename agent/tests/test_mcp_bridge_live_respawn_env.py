"""Fix round 2, Task 2 findings 1/2/3: the spawn env must not be frozen at
McpBridge construction time when the bridge was built WITHOUT an explicit
`env` (the production path — DeepSeekProvider calls
`McpBridge(registry, allowed_tools=..., event_log=...)` with no `env` kwarg).
orchestrator.main() builds the provider/bridge at `_make_provider` time,
BEFORE `run()` exports AMATERASU_EVENTS_FILE/AMATERASU_APEX_DIR/AMATERASU_RUN_ID.
Pre-fix, `_SessionPool` reused a frozen `env` dict snapshot for every spawn,
including a fault respawn — so a child spawned hours into a run still never
saw those run-scoped vars. Post-fix, `_spawn_one` calls a live `env_fn` that
re-reads `os.environ` at spawn time, so a respawn (or even the very next
checkout-triggering call) picks up anything exported since construction.

Every test here fails red against the pre-fix frozen-`dict(self._env)` /
frozen-pool-`env` code (the env_fn seam did not exist; `_SessionPool` took a
plain `env: dict | None` reused verbatim on every `_spawn_one`)."""
from __future__ import annotations

from amaterasu.agent.deepseek.mcp_bridge import McpBridge


class _RecordingSession:
    """Records the env it was spawned with into a module-level-ish list shared
    via closure, and raises on `call_tool` the first N times so the pool's
    fault-respawn path (`_SessionPool._replace`) is exercised deterministically."""
    def __init__(self, spawned_envs, *, fail_first_n_calls=0):
        self._spawned_envs = spawned_envs
        self._fail_first_n_calls = fail_first_n_calls
        self._calls = 0

    def list_tools(self):
        return [{"name": "noop", "description": "", "inputSchema": {}}]

    def call_tool(self, tool, args):
        self._calls += 1
        if self._calls <= self._fail_first_n_calls:
            raise RuntimeError("boom")
        return "ok"

    def close(self):
        pass


def _spawn_factory(spawned_envs, *, fail_first_n_calls=0):
    def spawn(argv, *, timeout, env=None, cwd=None):
        spawned_envs.append(dict(env or {}))
        return _RecordingSession(spawned_envs, fail_first_n_calls=fail_first_n_calls)
    return spawn


def test_respawn_picks_up_a_var_exported_after_construction_live_env(monkeypatch):
    """env=None (live/production default): a fault respawn must see a var
    exported to os.environ AFTER McpBridge.__init__ already ran — this is
    exactly orchestrator.run()'s AMATERASU_RUN_ID export landing after
    _make_provider built the bridge.

    Finish task 1 (lazy pool fill, redesign-mcproot.md): construction now
    spawns exactly ONE disposable PROBE session (tool-schema discovery,
    closed immediately, never added to the pool) -- spawn #1 below. The
    pool's first REAL member fills lazily on the first real `call_tool`
    (spawn #2), and the fault on that member's first call triggers one
    respawn (spawn #3) -- three spawns total, not the pre-lazy-fill two."""
    monkeypatch.delenv("AMATERASU_RUN_ID", raising=False)
    spawned_envs: list[dict] = []
    registry = {"mcpServers": {"x": {"command": "python3", "args": ["-m", "x"]}}}

    bridge = McpBridge(registry=registry,
                       spawn=_spawn_factory(spawned_envs, fail_first_n_calls=1))
    assert "x" in bridge._sessions
    assert len(spawned_envs) == 1, "construction spawns exactly one disposable probe"
    assert spawned_envs[0].get("AMATERASU_RUN_ID") is None

    monkeypatch.setenv("AMATERASU_RUN_ID", "run-live-123")
    try:
        bridge._sessions["x"].call_tool("noop", {})  # lazy real spawn, faults, respawns
    except RuntimeError:
        pass

    assert len(spawned_envs) == 3, (
        "expected probe + first real member + its one fault respawn")
    assert spawned_envs[-1].get("AMATERASU_RUN_ID") == "run-live-123", (
        "respawned child did not see AMATERASU_RUN_ID exported after construction "
        "-- the spawn env is still frozen"
    )


def test_explicit_caller_env_stays_frozen_across_respawn(monkeypatch):
    """A caller-supplied `env` (every test's own usage, e.g. env={}) must stay
    frozen/deterministic across a respawn -- this is the counterpart to the
    live-env test above and guards against over-correcting into always
    re-reading os.environ even when a test explicitly pinned the env.

    Finish task 1 (lazy pool fill): same +1 probe-spawn accounting as above."""
    monkeypatch.delenv("AMATERASU_RUN_ID", raising=False)
    spawned_envs: list[dict] = []
    registry = {"mcpServers": {"x": {"command": "python3", "args": ["-m", "x"]}}}

    bridge = McpBridge(registry=registry, env={},
                       spawn=_spawn_factory(spawned_envs, fail_first_n_calls=1))
    assert len(spawned_envs) == 1, "construction spawns exactly one disposable probe"
    assert spawned_envs[0].get("AMATERASU_RUN_ID") is None

    monkeypatch.setenv("AMATERASU_RUN_ID", "should-not-leak-in")
    try:
        bridge._sessions["x"].call_tool("noop", {})
    except RuntimeError:
        pass

    assert len(spawned_envs) == 3, (
        "expected probe + first real member + its one fault respawn")
    assert spawned_envs[-1].get("AMATERASU_RUN_ID") is None, (
        "an explicitly-supplied env must stay frozen/deterministic across a "
        "respawn, not pick up a live os.environ change"
    )
