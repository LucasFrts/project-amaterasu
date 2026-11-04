"""TASK 2 — arsenal MCP session pool: N independent sessions behind one bridge
entry so a width>1 wave stops serializing arsenal calls through one lock."""
from __future__ import annotations

import threading
import pytest

from amaterasu.agent.deepseek import mcp_bridge as mb
from amaterasu.agent.deepseek.mcp_bridge import _SessionPool, McpBridge, McpBusy


class _FakeSession:
    def __init__(self, argv, *, timeout=90, gate: threading.Event | None = None,
                 env: dict | None = None, cwd: str | None = None):
        self.argv = argv
        self._timeout = timeout
        self.closed = False
        self._gate = gate
        self.calls = 0
        self.env = env
        self.cwd = cwd
    def list_tools(self):
        return [{"name": "run", "description": "run", "inputSchema": {}}]
    def call_tool(self, tool, args):
        self.calls += 1
        if self._gate is not None:
            self._gate.wait(5)
        return f"{id(self)}:{tool}"
    def close(self):
        self.closed = True


def test_pool_runs_two_calls_concurrently():
    # size 2: two calls can be in flight at once (distinct members) — a Barrier(2)
    # only releases if BOTH threads are inside call_tool simultaneously.
    barrier = threading.Barrier(2, timeout=5)
    def spawn(argv, **kw):
        s = _FakeSession(argv, **kw)
        orig = s.call_tool
        def gated(tool, args):
            barrier.wait()          # both members must be checked out at once
            return orig(tool, args)
        s.call_tool = gated
        return s
    pool = _SessionPool(spawn, ["x"], size=2, timeout=90)
    errs = []
    def worker():
        try:
            pool.call_tool("run", {})
        except Exception as e:  # BrokenBarrier if serialized
            errs.append(e)
    ts = [threading.Thread(target=worker) for _ in range(2)]
    [t.start() for t in ts]; [t.join(6) for t in ts]
    assert not errs, f"pool serialized two calls (expected concurrent): {errs}"


def test_pool_size_one_exhaustion_raises_mcpbusy(monkeypatch):
    monkeypatch.setattr(mb, "MCP_LOCK_WAIT", 0.2)
    held = threading.Event()
    pool = _SessionPool(lambda argv, **kw: _FakeSession(argv, gate=held, **kw),
                        ["x"], size=1, timeout=90)
    t = threading.Thread(target=lambda: pool.call_tool("run", {}))
    t.start()
    try:
        import time; time.sleep(0.05)   # let the first call check out the sole member
        with pytest.raises(McpBusy):
            pool.call_tool("run", {})    # no member free -> bounded wait -> McpBusy
    finally:
        held.set(); t.join(6)


def test_pool_exposes_timeout_for_retry_budget():
    pool = _SessionPool(lambda argv, **kw: _FakeSession(argv, **kw), ["x"],
                        size=2, timeout=420)
    assert pool._timeout == 420


def test_pool_close_closes_no_members_when_never_used():
    """Finish task 1 (lazy fill): a pool whose tools are never called spawns no
    long-lived session. Closing it before any checkout must not spawn anything
    just to close it."""
    made = []
    def spawn(argv, **kw):
        s = _FakeSession(argv, **kw); made.append(s); return s
    pool = _SessionPool(spawn, ["x"], size=3, timeout=90)
    pool.close()
    assert made == []


def test_pool_close_closes_only_the_members_actually_used():
    made = []
    def spawn(argv, **kw):
        s = _FakeSession(argv, **kw); made.append(s); return s
    pool = _SessionPool(spawn, ["x"], size=3, timeout=90)
    pool.call_tool("run", {})           # lazily spawns exactly 1 of the 3
    pool.close()
    assert len(made) == 1 and all(s.closed for s in made)


def test_bridge_gives_arsenal_a_pool_generic_size_one():
    """Finish task 1 (lazy fill): build time only spawns ONE disposable probe
    session per server (for tool-schema discovery) regardless of that
    server's configured pool size -- the pool itself (ARSENAL_SESSION_POOL_SIZE
    members for arsenal) only fills lazily once real hunt calls are made,
    which happens after orchestrator.run()'s env exports."""
    from amaterasu.agent.config import ARSENAL_SESSION_POOL_SIZE
    spawned = {"n": 0}
    def spawn(argv, **kw):
        spawned["n"] += 1
        return _FakeSession(argv, **kw)
    reg = {"mcpServers": {
        "arsenal": {"command": "python3", "args": ["-m", "a"]},
        "rag": {"command": "python3", "args": ["-m", "b"]}}}
    b = McpBridge(reg, env={}, spawn=spawn)
    # one disposable discovery probe per server, not per pool slot
    assert spawned["n"] == 2
    names = [s["function"]["name"] for s in b.schemas()]
    assert "mcp__arsenal__run" in names and "mcp__rag__run" in names
    # the real arsenal pool still grows up to its configured size on demand
    for _ in range(ARSENAL_SESSION_POOL_SIZE):
        assert b.call("mcp__arsenal__run", {}).split(":")[0] != ""
    assert spawned["n"] == 2 + ARSENAL_SESSION_POOL_SIZE


def test_pool_size_invariant_matches_wave_width():
    from amaterasu.agent.config import ARSENAL_SESSION_POOL_SIZE, HUNT_WAVE_WIDTH
    assert ARSENAL_SESSION_POOL_SIZE == HUNT_WAVE_WIDTH


def test_pool_respawns_poisoned_session_on_fault(monkeypatch):
    # A timed-out session desyncs its stdio (the 420s arsenal case). It must NOT
    # be returned to the pool; it is closed + replaced so the next checkout gets a
    # healthy session, not the poisoned one.
    monkeypatch.setattr(mb, "MCP_LOCK_WAIT", 0.5)
    made = []
    def spawn(argv, **kw):
        s = _FakeSession(argv, **kw)
        made.append(s)
        # first-spawned session raises on call (poisoned); later ones work
        if len(made) == 1:
            def boom(tool, args):
                raise TimeoutError("arsenal 420s")
            s.call_tool = boom
        return s
    pool = _SessionPool(spawn, ["x"], size=1, timeout=90)
    with pytest.raises(TimeoutError):
        pool.call_tool("run", {})
    assert made[0].closed, "poisoned session not closed"
    # a fresh session was spawned to refill the pool; next call works
    assert pool.call_tool("run", {}).endswith(":run")
    assert len(made) == 2


def test_respawn_failure_logs_and_drains_distinctly(monkeypatch):
    # all members fault AND respawn fails -> pool drains; must emit a drain event
    # and the McpBusy message must say "pool empty", not "all busy".
    monkeypatch.setattr(mb, "MCP_LOCK_WAIT", 0.2)
    calls = {"n": 0}
    class _Elog:
        def __init__(self): self.events = []
        def emit(self, t, **kw): self.events.append((t, kw))
        def subsystem(self, name, **kw): self.events.append((name, kw))
    elog = _Elog()
    def spawn(argv, **kw):
        calls["n"] += 1
        if calls["n"] == 1:
            s = _FakeSession(argv, **kw)
            def boom(tool, args): raise TimeoutError("desync")
            s.call_tool = boom
            return s
        raise RuntimeError("respawn failed")   # replacement can't spawn
    pool = _SessionPool(spawn, ["x"], size=1, timeout=90, event_log=elog)
    import pytest as _pt
    with _pt.raises(TimeoutError):
        pool.call_tool("run", {})              # faults -> _replace -> respawn fails
    assert any("drain" in str(e[0]).lower() or "drain" in str(e[1]).lower()
               for e in elog.events), f"no drain emit: {elog.events}"
    with _pt.raises(McpBusy) as ei:
        pool.call_tool("run", {})              # pool now empty
    assert "empty" in str(ei.value).lower(), f"message not distinct: {ei.value}"
