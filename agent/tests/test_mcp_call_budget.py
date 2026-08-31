"""A live SIGUSR1 thread dump caught two hunt-wave threads wedged on one MCP
session: one inside `_rpc` holding the session lock through a 420s arsenal read,
the other blocked on that same lock with no timeout. With TimeoutError retryable
and MCP_CALL_RETRIES=2, one call can hold the lock for 3x420s = 21 minutes while
every sibling hunt thread waits behind it, and no per-hunt watchdog covers a lock
wait.

Two invariants pinned here: a call's retries share ONE wall-clock budget, and a
thread never waits on the session lock forever."""
from __future__ import annotations

import threading
import time

from amaterasu.agent.deepseek import mcp_bridge


class _Session:
    def __init__(self, exc=None):
        self.exc = exc
        self.calls = 0

    def call_tool(self, tool, args):
        self.calls += 1
        if self.exc is not None:
            raise self.exc
        return "ok"


def _bridge(session):
    b = mcp_bridge.McpBridge.__new__(mcp_bridge.McpBridge)
    b._index = {"mcp__arsenal__run": ("arsenal", "run")}
    b._sessions = {"arsenal": session}
    b._event_log = None
    return b


def test_retries_share_one_wall_clock_budget(monkeypatch):
    """Three sequential 420s reads must be unreachable: once the budget is spent,
    the call gives up instead of starting another attempt."""
    session = _Session(exc=TimeoutError("read timed out"))
    b = _bridge(session)
    monkeypatch.setattr(mcp_bridge, "MCP_CALL_BUDGET", 0.15)
    monkeypatch.setattr(mcp_bridge, "MCP_RETRY_BACKOFF", 0.1)
    start = time.monotonic()
    out = b.call("mcp__arsenal__run", {})
    elapsed = time.monotonic() - start
    assert "ERROR" in out
    assert elapsed < 1.0
    assert session.calls <= 2       # the budget cut the retry chain short


def test_budget_does_not_stop_the_first_attempt(monkeypatch):
    """A budget must never pre-empt attempt #1 — that would break every call."""
    session = _Session()
    b = _bridge(session)
    monkeypatch.setattr(mcp_bridge, "MCP_CALL_BUDGET", 0.0)
    assert b.call("mcp__arsenal__run", {}) == "ok"
    assert session.calls == 1


def test_a_wedged_call_does_not_park_its_sibling_forever(monkeypatch):
    """The dumped hang: thread B waits on the lock thread A holds. B must fail fast
    with an attributable error rather than park indefinitely."""
    monkeypatch.setattr(mcp_bridge, "MCP_LOCK_WAIT", 0.2)
    s = mcp_bridge.McpStdioSession.__new__(mcp_bridge.McpStdioSession)
    s._lock = threading.Lock()
    s._timeout = 5
    s._lock.acquire()               # stand in for the wedged sibling thread
    try:
        start = time.monotonic()
        try:
            s._rpc("tools/call", {})
        except mcp_bridge.McpBusy as exc:
            elapsed = time.monotonic() - start
            assert "busy" in str(exc).lower()
        else:
            raise AssertionError("a blocked session lock must raise McpBusy")
    finally:
        s._lock.release()
    assert elapsed < 2.0


def test_busy_is_surfaced_as_an_error_not_a_silent_retry_storm(monkeypatch):
    session = _Session(exc=mcp_bridge.McpBusy("session busy"))
    b = _bridge(session)
    out = b.call("mcp__arsenal__run", {})
    assert "ERROR" in out and "busy" in out.lower()
    assert session.calls == 1       # never retried — the server is occupied, not flaky


def test_unknown_tool_still_reports_plainly():
    assert "unknown MCP tool" in _bridge(_Session()).call("mcp__nope__nope", {})
