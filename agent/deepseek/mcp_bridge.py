"""Bridge MCP stdio servers to DeepSeek function-calls. SSE/unresolved-env
servers are skipped (logged), never fatal — a missing BURP_MCP_JAR must not
break a run."""
from __future__ import annotations

import json
import logging
import os
import re
import select
import subprocess
import threading
import time
from typing import Callable

import queue

from amaterasu.agent.config import (ARSENAL_MCP_CALL_TIMEOUT, CHROME_MCP_CALL_TIMEOUT,
                                     MCP_CALL_BUDGET,
                                     MCP_CALL_TIMEOUT, MCP_LOCK_WAIT,
                                     MCP_RETRY_BACKOFF, ARSENAL_SESSION_POOL_SIZE)
from amaterasu.agent.mcp.rooting import ensure_import_root_env, import_root
# Finish task 5 (redesign-mcproot.md): HUMAN_NEEDED_REMEDY/human_needed_detail
# moved to agent/telemetry.py (a provider-agnostic module, where EventLog
# lives) because two of its four reasons are raised by orchestrator.py and
# session_refresh.py, neither of which may depend on a DeepSeek-specific
# module just for a telemetry vocabulary. Re-exported here, unchanged in
# shape and identity, for back-compat -- agent/deepseek/provider.py imports
# human_needed_detail from THIS module, and that import must keep working.
from amaterasu.agent.telemetry import HUMAN_NEEDED_REMEDY, human_needed_detail  # noqa: F401


class McpBusy(Exception):
    """The session is occupied by another thread past MCP_LOCK_WAIT. Distinct from
    TimeoutError on purpose: a busy server is not a flaky one, so retrying just
    lengthens the queue that caused the wait."""

_log = logging.getLogger(__name__)

_UNRESOLVED = re.compile(r"\$\{[^}]+\}")


def _call_timeout_for(name: str) -> float:
    """Per-MCP-server tool-call timeout ceiling.

    Arsenal runs slow external scanners (nuclei/sqlmap reach 360s) so it keeps the
    long 420s exec cap. Chrome's tools are interactive and near-instant (navigate,
    evaluate_script, take_snapshot); the ONLY way a chrome call stalls for the full
    90s MCP_CALL_TIMEOUT is a self-wedge — an open JS dialog (alert/confirm/prompt)
    that chrome-devtools-mcp does not auto-dismiss, blocking the follow-up tool call
    until the JSON-RPC pipe is severed. Capping chrome at 30s bounds that residual
    waste (the dialog auto-dismiss in browser_backend.CDPBackend makes it rare).
    Every other server uses the generic 90s ceiling."""
    if name == "arsenal":
        return ARSENAL_MCP_CALL_TIMEOUT
    if name == "chrome":
        return CHROME_MCP_CALL_TIMEOUT
    return MCP_CALL_TIMEOUT


def _dismiss_chrome_dialog(session, result: str) -> None:
    """Dismiss an OPEN JavaScript dialog reported in a chrome-devtools-mcp tool
    response, so the FOLLOW-UP tool call is not wedged.

    chrome-devtools-mcp does NOT auto-dismiss alert()/confirm()/prompt() — it leaves
    the dialog open and an open dialog blocks the next tool call until the per-call
    ceiling (CHROME_MCP_CALL_TIMEOUT=30s). The hunt agent drives chrome DIRECTLY over
    this bridge (mcp__chrome__*) and an XSS hunt fires alert() payloads nearly every
    turn, so without this the agent's chrome path wedged on almost every call and
    ground at 30s/call across every lead — the 2026-11-29 overnight/full-eval wedge
    (py-spy: the hunt loop parked in this bridge's _read_line after
    mcp__chrome__new_page; a peer full-eval sat 4h48m the same way). The DOM-oracle
    path already self-guards via browser_backend.CDPBackend._guard_dialog; this brings
    the agent's bridge path to parity. Best-effort — never raises."""
    try:
        from amaterasu.agent.browser_backend import _parse_dialog_notice
        if _parse_dialog_notice(result) is None:
            return
        session.call_tool("handle_dialog", {"action": "dismiss"})
    except Exception:
        pass


def _merge_env(base: dict, overlay: dict) -> dict:
    """`overlay` (the registry's resolved `env` block) wins over `base` (the
    inherited process/caller env) for every key EXCEPT `PYTHONPATH`, which is
    PREPENDED rather than replaced: the registry value's entries come first
    (dedup-preserving their own order), then whatever `base` already had,
    minus duplicates. Before this, `{**base, **overlay}` let a registry
    PYTHONPATH entry (nearly always just `${AMATERASU_IMPORT_ROOT}`) silently
    REPLACE an operator-set PYTHONPATH outright for every python MCP child."""
    merged = {**base, **overlay}
    if "PYTHONPATH" in overlay:
        seen: set[str] = set()
        parts: list[str] = []
        for pp in (overlay["PYTHONPATH"], base.get("PYTHONPATH", "")):
            for p in pp.split(os.pathsep):
                if p and p not in seen:
                    seen.add(p)
                    parts.append(p)
        merged["PYTHONPATH"] = os.pathsep.join(parts)
    return merged


def _resolve(token: str, env: dict) -> str | None:
    """Substitute ${VAR} / ${VAR:-default}. Return None if any var is unresolved."""
    has_unresolved = False

    def sub(m):
        nonlocal has_unresolved
        body = m.group(0)[2:-1]
        name, has_default_sep, default = body.partition(":-")
        if name in env:
            return env[name]
        if has_default_sep:          # ${VAR:-fallback} — use the fallback
            return default
        has_unresolved = True        # ${VAR} with no env entry and no default
        return m.group(0)            # keep original so caller can see it

    out = _UNRESOLVED.sub(sub, token)
    return None if has_unresolved else out


class _SessionPool:
    """A pool of N independent sessions behind ONE bridge entry, so a width>1 hunt
    wave stops serializing a server's calls through a single session lock. Presents
    the same surface the bridge uses on a session (`call_tool`, `list_tools`,
    `close`, `_timeout`).

    A `queue.Queue` gives backpressure: checkout blocks up to `MCP_LOCK_WAIT`, then
    raises `McpBusy` (same class/semantics as the single-session lock-wait, so the
    bridge's retry short-circuit is unchanged). A session that FAULTS (a timed-out
    arsenal call leaves its stdio desynced — the late JSON-RPC reply would poison
    the next caller) is NOT returned to the pool: it is closed and replaced by a
    fresh session, so the pool stays N healthy sessions instead of degrading to N-1
    under the very slow-tool case this exists to fix. size=1 is behaviorally a
    single bare session.

    LAZY FILL (Finish task 1, redesign-mcproot.md): `__init__` spawns NOTHING.
    `McpBridge._build` constructs this pool and immediately calls `list_tools()`
    for schema discovery, well BEFORE `orchestrator.run()` exports
    `AMATERASU_EVENTS_FILE`/`AMATERASU_APEX_DIR`/`AMATERASU_RUN_ID` (`_make_provider`
    at `orchestrator.py:4312` precedes those exports at `:1570-1577`). Eagerly
    spawning `size` real members here would freeze that pre-export env into every
    long-lived member for the whole run, so `mcp__memory__recall` would return `[]`
    and `mcp__replay__*` could never resolve a named identity. `list_tools()` below
    spawns one DISPOSABLE probe session for discovery and closes it immediately,
    never adding it to the pool; the pool's real members spawn lazily on the first
    real `call_tool`/`list_tools` checkout made during the actual run — well after
    the exports, through `_env_fn` (already re-read live at every spawn)."""

    def __init__(self, spawn, argv: list[str], *, size: int, timeout: float,
                 event_log=None, name: str = "",
                 env_fn: Callable[[], dict] | None = None,
                 cwd: str | None = None):
        self._spawn = spawn
        self._argv = argv
        self._timeout = timeout              # per-attempt ceiling the retry-budget reads
        self._event_log = event_log
        self._name = name
        # Finish task 2 (Stage 5 D9/F15): the cwd every child is spawned with.
        # None (the default) keeps every pre-existing fake/spawn stub that
        # doesn't declare a `cwd` parameter working unmodified -- additive,
        # same convention as `env_fn` below -- and the production call site
        # (`McpBridge._build`) always passes a real value.
        self._cwd = cwd
        # A CALLABLE, not a frozen dict: every spawn (including a fault respawn,
        # which can happen hours into a run) re-invokes this to pick up anything
        # that changed in the live process env since the pool was built — e.g.
        # orchestrator.run() exports AMATERASU_EVENTS_FILE/APEX_DIR/RUN_ID AFTER
        # the provider (and therefore this bridge) is constructed
        # (orchestrator.py's _make_provider precedes those exports). A frozen
        # snapshot would mean every respawned python MCP child -- memory, replay,
        # arsenal's audit log -- never sees those vars for the rest of the run.
        self._env_fn = env_fn
        self._size = max(1, size)
        self._q: queue.Queue = queue.Queue(maxsize=self._size)
        # _members is mutated (append/remove/list) only by the one thread holding a
        # checked-out session (plus construction/close) — relied on as atomic on
        # CPython (GIL). No separate lock: the queue is the sync primitive.
        self._members: list = []
        # Guards the lazy-fill decision itself ("have we spawned `size` members
        # yet?") across concurrent first-checkouts from a width>1 wave -- without
        # it two threads racing the very first checkout could both see
        # len(_members) < size and over-spawn past the configured pool size.
        self._fill_lock = threading.Lock()

    def _spawn_one(self):
        # Additive, not a breaking signature change: `env` is passed to the
        # injected `spawn` callable only when the pool actually has one, so a
        # pre-existing fake/spawn stub with no `env` parameter (every test
        # built before this pool carried an env) keeps working unmodified.
        kwargs = {"timeout": self._timeout}
        if self._env_fn is not None:
            kwargs["env"] = self._env_fn()
        if self._cwd is not None:
            kwargs["cwd"] = self._cwd
        return self._spawn(self._argv, **kwargs)

    def _ensure_filled_one(self) -> None:
        """Lazily spawn ONE member if the pool hasn't reached `size` yet, and
        queue it. Called at the top of every `_checkout()` so the first `size`
        concurrent checkouts each contribute one fresh member (preserving the
        width>1 concurrency property) and every checkout after that just waits
        on the queue, same as the old eager-fill pool.

        A spawn failure here is swallowed (logged), not raised: `_checkout`'s
        own `queue.Empty` branch already distinguishes "pool empty, server is
        down" from "pool busy" -- letting a raw exception escape here instead
        would surface as an unrelated crash on every subsequent call once a
        server is permanently down, rather than that distinct McpBusy."""
        with self._fill_lock:
            if len(self._members) >= self._size:
                return
            try:
                s = self._spawn_one()
            except Exception as exc:
                _log.warning(f"mcp_bridge: {self._name or 'pool'} lazy spawn "
                             f"failed ({exc})")
                return
            self._members.append(s)
        self._q.put(s)

    def _checkout(self):
        self._ensure_filled_one()
        try:
            return self._q.get(timeout=MCP_LOCK_WAIT)
        except queue.Empty:
            # Distinguish genuine contention (members alive, all busy) from a
            # drained pool (every member faulted AND respawn failed) — the latter
            # is a dead server mislabeled as "busy", a known hard-to-diagnose stall
            # class (project_mcp_session_pool_contention / project_hunt_no_watchdog_hang).
            if not self._members:
                raise McpBusy(f"MCP session pool empty: all sessions faulted and "
                              f"respawn failed{(' ('+self._name+')') if self._name else ''} "
                              f"— server is down, not busy")
            raise McpBusy(f"MCP session pool busy: all {self._q.maxsize} sessions "
                          f"in use past {MCP_LOCK_WAIT}s")

    def _replace(self, dead) -> None:
        """Close a faulted session and refill the pool with a fresh one. If the
        respawn itself fails, the pool shrinks by one rather than re-queue a
        poisoned session — a later call still has the other members."""
        try:
            if getattr(dead, "close", None) is not None:
                dead.close()
        except Exception:
            pass
        try:
            self._members.remove(dead)
        except ValueError:
            pass
        try:
            fresh = self._spawn_one()
            self._members.append(fresh)
            self._q.put(fresh)
        except Exception as exc:
            # Respawn failed -> the pool just shrank. Surface it: a silently
            # draining pool later raises a misleading "all busy" McpBusy. Log +
            # emit so the real cause (respawn failure, possibly a drained pool) is
            # visible in events.jsonl / cost_report.
            remaining = len(self._members)
            _log.warning(f"mcp_bridge: {self._name or 'pool'} respawn failed "
                         f"({exc}); {remaining} session(s) left")
            if self._event_log is not None:
                try:
                    self._event_log.emit("mcp_pool_drain",
                                         detail={"server": self._name,
                                                 "remaining": remaining,
                                                 "reason": str(exc)[:120]})
                except Exception:
                    pass

    def call_tool(self, tool: str, args: dict) -> str:
        sess = self._checkout()
        try:
            result = sess.call_tool(tool, args)
        except Exception:
            self._replace(sess)              # poisoned stdio — do not re-queue
            raise
        self._q.put(sess)
        return result

    def list_tools(self):
        """Tool-schema discovery, called exactly once per server by
        `McpBridge._build` right after construction -- which happens before
        `orchestrator.run()` exports the run-identity env (see the class
        docstring). Spawning a REAL pool member here would freeze that
        pre-export env into a long-lived session for the rest of the run, so
        this spawns a single DISPOSABLE probe session instead -- never added
        to `_members`/`_q` -- reads its tools, and closes it immediately. The
        pool's real members still fill lazily, from `call_tool`, on first use
        during the actual run."""
        probe = self._spawn_one()
        try:
            return probe.list_tools()
        finally:
            if getattr(probe, "close", None) is not None:
                try:
                    probe.close()
                except Exception:
                    pass

    def close(self) -> None:
        for s in list(self._members):
            if getattr(s, "close", None) is not None:
                try:
                    s.close()
                except Exception:
                    pass
        self._members.clear()


class McpStdioSession:
    """Newline-delimited JSON-RPC over a spawned process' stdio."""
    def __init__(self, argv: list[str], *, timeout: float = MCP_CALL_TIMEOUT,
                 env: dict | None = None, cwd: str | None = None):
        # Finish task 2 (Stage 5 D9/F15): `cwd` lets a relative-path registry
        # entry (`agent/mcp/launch.py`) resolve the same way under this
        # bridge as under Claude Code's own project-`.mcp.json` convention
        # (cwd = the repo root, confirmed by binary-string analysis of the
        # installed `claude` CLI -- see
        # docs/superpowers/plans/2026-10-24-mcp-import-rooting.md's
        # 2026-10-31 round-2 note). `None` keeps the previous
        # inherit-the-caller's-cwd behavior for any caller that doesn't pass
        # one (every pre-existing direct construction of this class).
        self._proc = subprocess.Popen(argv, stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, text=True, bufsize=1,
                                      env=env, cwd=cwd)
        self._id = 0
        self._timeout = timeout
        self._rbuf = b""                       # unparsed stdout bytes (see _read_line)
        # One session is shared across the concurrent hunt threads of a width>1 wave.
        # A JSON-RPC request+response is one indivisible transaction over this stdio
        # pair (shared _id, shared stdin, single readline stream), so serialize the
        # whole exchange — else threads interleave writes / steal each other's
        # responses and the read loop drops a mismatched-id line, hanging both calls.
        self._lock = threading.Lock()
        self._rpc("initialize", {"protocolVersion": "2024-11-05",
                                 "capabilities": {}, "clientInfo":
                                 {"name": "amaterasu", "version": "1"}})
        self._notify("notifications/initialized", {})

    def _rpc(self, method: str, params: dict) -> dict:
        # Bounded acquire: one stdio session serializes every hunt thread in a
        # width>1 wave, and an unbounded wait here parked a sibling thread for the
        # whole of a wedged 420s read chain (live thread dump, 2026-08-31).
        if not self._lock.acquire(timeout=MCP_LOCK_WAIT):
            raise McpBusy(f"MCP session busy: '{method}' waited "
                          f"{MCP_LOCK_WAIT}s for another thread's call")
        try:
            self._id += 1
            rid = self._id
            msg = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}
            self._proc.stdin.write(json.dumps(msg) + "\n")
            self._proc.stdin.flush()
            deadline = time.monotonic() + self._timeout
            while True:
                line = self._read_line(deadline, method)
                if line is None:
                    return {}                  # EOF
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if obj.get("id") == rid:
                    return obj.get("result", {})
        finally:
            self._lock.release()

    def _read_line(self, deadline: float, method: str) -> str | None:
        """Read one newline-terminated line from stdout, fully bounded by `deadline`.

        select()+os.read on the raw fd, buffering bytes until a '\\n'. NEVER a
        blocking readline(): select() only guarantees SOME data is ready, so a
        wedged server that writes a partial line (no newline) makes readline() block
        forever — the chrome-devtools-mcp hang. Here a partial line just loops back to
        select() and hits the deadline. Returns the line without its newline, or None
        on EOF; raises TimeoutError at the deadline."""
        fd = self._proc.stdout.fileno()
        while True:
            nl = self._rbuf.find(b"\n")
            if nl >= 0:
                line = self._rbuf[:nl]
                self._rbuf = self._rbuf[nl + 1:]
                return line.decode("utf-8", "replace")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"MCP rpc '{method}' timed out after {self._timeout}s")
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                continue                       # re-check remaining -> raises at deadline
            chunk = os.read(fd, 65536)
            if not chunk:
                return None                    # EOF
            self._rbuf += chunk

    def _notify(self, method: str, params: dict) -> None:
        msg = {"jsonrpc": "2.0", "method": method, "params": params}
        with self._lock:
            self._proc.stdin.write(json.dumps(msg) + "\n")
            self._proc.stdin.flush()

    def close(self) -> None:
        """Terminate the subprocess and wait for it to exit."""
        try:
            self._proc.terminate()
            self._proc.wait(timeout=5)
        except Exception:
            pass

    def list_tools(self) -> list[dict]:
        return self._rpc("tools/list", {}).get("tools", [])

    def call_tool(self, tool: str, args: dict) -> str:
        res = self._rpc("tools/call", {"name": tool, "arguments": args})
        parts = [c.get("text", "") for c in res.get("content", [])
                 if c.get("type") == "text"]
        return "\n".join(parts) if parts else json.dumps(res)


def _tool_allowed(fq: str, allowed) -> bool:
    """fq like 'mcp__burp__send_http1_request'. allowed entries may be exact fq
    names or wildcard 'mcp__<server>__*'. Non-mcp entries (Bash(...)) never match."""
    if allowed is None:
        return True
    for pat in allowed:
        if pat == fq:
            return True
        if pat.endswith("__*") and fq.startswith(pat[:-1]):   # 'mcp__x__*' -> 'mcp__x__'
            return True
    return False


def _server_allowed(server: str, allowed) -> bool:
    """True if any allowed pattern targets this server (so we can skip spawning a
    fully-filtered-out server, e.g. burp under --burp off)."""
    if allowed is None:
        return True
    prefix = f"mcp__{server}__"
    return any(p.startswith(prefix) for p in allowed)


class McpBridge:
    def __init__(self, registry: dict, *, env: dict | None = None,
                 spawn: Callable[[list[str]], object] | None = None,
                 allowed_tools=None, event_log=None):
        # Root the bridge's OWN resolution env (not just each spawned child's):
        # the registry's ${AMATERASU_IMPORT_ROOT} tokens (argv and `env` blocks
        # alike) must resolve here, or every python MCP server — rag, arsenal,
        # replay, memory, capabilities, cve, hackerone — is skipped fail-closed
        # before `_build`'s own per-server `ensure_import_root_env(spawn_env)`
        # ever runs. `ensure_import_root_env` is idempotent (rooting.py), so
        # rooting twice (here and again in `_build`) is safe belt-and-braces.
        # Caller-supplied `env` (every test passes one, e.g. env={}) is honored
        # verbatim and frozen, same as before this comment -- deterministic
        # tests must stay deterministic. The production default (env=None,
        # DeepSeekProvider never passes one) is different: `self._env` below is
        # still used once, here, to resolve this run's ${VAR} tokens in the
        # registry (argv + env blocks), but the actual per-spawn child env is
        # recomputed from the LIVE os.environ at spawn time (see `_build`'s
        # `env_fn`), because run()'s AMATERASU_EVENTS_FILE/APEX_DIR/RUN_ID
        # exports land after this bridge (and its initial spawns) are built.
        self._env_is_live = env is None
        self._env = ensure_import_root_env(env if env is not None else os.environ)
        self._spawn = spawn or McpStdioSession
        # Finish task 2 (Stage 5 D9/F15): every child spawns with cwd = the
        # repo root (<import_root>/amaterasu), derived straight from
        # `import_root()` -- never from the (possibly stale) env this bridge
        # was given -- so a relative-path registry entry resolves the same
        # way here as under Claude Code's own project-`.mcp.json` spawn
        # (see `McpStdioSession.__init__`'s docstring comment). Computed
        # once, from this file's own location on disk, immune to whatever
        # AMATERASU_IMPORT_ROOT happens to be sitting in `env`/`os.environ`.
        self._spawn_cwd = str(import_root() / "amaterasu")
        self._allowed = allowed_tools
        self._event_log = event_log
        self._sessions: dict[str, object] = {}       # server -> session
        self._index: dict[str, tuple[str, str]] = {}  # fq name -> (server, tool)
        self._schemas: list[dict] = []
        # Buffers (kind, detail) records emitted during __init__/_build when
        # `self._event_log is None` -- the PRODUCTION ordering
        # (`orchestrator.py::_make_provider` builds the bridge with no
        # `event_log`; `provider.event_log = elog` wires one in only AFTER
        # construction, `orchestrator.py:1623`). Without this buffer every
        # skip/alarm recorded during construction is lost forever the moment
        # a real EventLog attaches, because `_emit_skip`/
        # `_alarm_if_arsenal_required_but_absent` short-circuited on
        # `self._event_log is None` and never looked back. Bounded at one
        # record per registry server (+1 for the single arsenal alarm) --
        # the natural ceiling, since each server produces at most one skip.
        self._pending_events: list[tuple[str, dict]] = []
        # Shape-guard the CONTAINER itself (round 2 review): a registry whose
        # `mcpServers` is not an object ({"mcpServers": null}/7/[...]/"x", a
        # hand-edit or a partial/non-atomic write of a generated file -- see
        # `materialize_chrome_bundle`'s amaterasu-mcp.loopback.json) used to
        # blow up `len(...)` or `.items()` right here, raising OUT of
        # `__init__` entirely. That is a worse failure than any one
        # malformed server entry: it kills the WHOLE bridge before
        # `_build`'s own per-entry guards (and the arsenal-absent alarm
        # below) ever run. Degrade it to "no servers" instead, same as an
        # empty registry -- `_build` then skips are a no-op and the arsenal
        # alarm still fires normally if `allowed_tools` expected arsenal.
        mcp_servers = registry.get("mcpServers", {})
        if not isinstance(mcp_servers, dict):
            mcp_servers = {}
        self._pending_cap = len(mcp_servers) + 1
        self._build(mcp_servers)
        self._alarm_if_arsenal_required_but_absent()

    def attach_event_log(self, event_log) -> None:
        """Wire a real EventLog in after construction and drain any
        skip/alarm records buffered while `self._event_log was None` -- the
        counterpart to `_record_or_emit` below. This is the method
        `DeepSeekProvider.event_log`'s setter calls (`agent/deepseek/
        provider.py`) so the real orchestrator wiring order
        (`provider.event_log = elog` happening after the provider, and
        therefore this bridge, is constructed) does not silently drop every
        construction-time record. Also propagates the log to every already
        -spawned `_SessionPool` so a later `mcp_pool_drain` (ongoing retry
        telemetry, not a construction-time event) reaches the real log too."""
        self._event_log = event_log
        for session in self._sessions.values():
            if hasattr(session, "_event_log"):
                session._event_log = event_log
        if event_log is None:
            return
        pending, self._pending_events = self._pending_events, []
        for kind, detail in pending:
            try:
                event_log.emit(kind, detail=detail)
            except Exception:
                pass

    def _record_or_emit(self, kind: str, detail: dict) -> None:
        """Emit immediately when a real log is attached; otherwise buffer
        (bounded) for `attach_event_log` to drain later. Never allowed to
        raise: called from inside `__init__`/`_build`, and a broken
        event_log must not take the whole bridge down with it."""
        if self._event_log is not None:
            try:
                self._event_log.emit(kind, detail=detail)
            except Exception:
                pass
            return
        if len(self._pending_events) < self._pending_cap:
            self._pending_events.append((kind, detail))

    def _emit_skip(self, name: str, reason: str, *, extra: dict | None = None) -> None:
        """Best-effort `mcp_server_skipped` event alongside the existing
        `_log.warning`/`_log.info` at each skip site in `_build`. Without this, a
        skipped server (filtered / unresolved-command / malformed-env /
        unresolved-env / malformed-argv / spawn-failed) leaves no trace anywhere
        in events.jsonl, cost_report or the TUI health view -- the only signal
        was a stdlib logger the repo configures no handler for, which goes to
        Python's last-resort stderr handler and is invisible under the TUI.
        Folded into the health view's existing `mcp` section via `_h_mcp_event`
        (`agent/tui/aggregate.py`'s `_HANDLERS`) -- no new plumbing there."""
        self._record_or_emit("mcp_server_skipped",
                             {"server": name, "reason": reason, **(extra or {})})

    def _alarm_if_arsenal_required_but_absent(self) -> None:
        """Arsenal absent from `self._sessions` while `allowed_tools` itself
        lists `mcp__arsenal__*` patterns is never a legitimate configuration --
        the hunt loop was explicitly told arsenal tools are callable, and every
        lead that needs them (OOB oracle, response-differ, h1-idor-scanner, …)
        silently dies at `suspected` with the run still reporting "0 findings"
        clean. Routed through the existing `human_needed` event type
        (`session_refresh.py`'s own shape: reason/severity/action) rather than a
        new one, so it lands in the Health view's `humano` critical section
        (`health.py::_build_humano`) with zero new TUI plumbing."""
        if self._allowed is None or "arsenal" in self._sessions:
            return
        if not any(p.startswith("mcp__arsenal__") for p in self._allowed):
            return
        _log.error("mcp_bridge: allowed_tools lists mcp__arsenal__* but no "
                   "arsenal MCP session was built -- every lead needing "
                   "arsenal (OOB oracle, response-differ, h1-idor-scanner, …) "
                   "will silently die at suspected")
        self._record_or_emit(
            "human_needed",
            # Task 10: routed through the declared mapping above, not a
            # hand-rolled `remedy` literal (that was Task 8's shape).
            human_needed_detail(
                "arsenal_mcp_required_but_absent",
                action="check arsenal MCP server spawn (command/env "
                       "resolution, container health) -- "
                       "allowed_tools lists mcp__arsenal__* but no "
                       "arsenal session was built"))

    def _build(self, servers: dict) -> None:
        for name, cfg in servers.items():
            if not _server_allowed(name, self._allowed):
                _log.info(f"mcp_bridge: skipping '{name}' (filtered out by allowed_tools)")
                self._emit_skip(name, "filtered")
                continue
            # Shape-guard the registry ENTRY ITSELF before any `.get()` on it --
            # a bare str/list/None entry (a hand-edit that writes
            # `"rag": "python3 -m ..."` instead of an object) must skip just
            # this server, same as every other malformed-shape case below.
            # Review finding (Task 6 round 1): this check used to sit AFTER
            # `cfg.get("command", "")`, so a non-dict `cfg` raised
            # `AttributeError` straight out of `_build`/`__init__` and killed
            # every already-resolved sibling server, not just this one.
            if not isinstance(cfg, dict):
                _log.warning(f"mcp_bridge: skipping '{name}' (registry entry is not an object)")
                self._emit_skip(name, "malformed-argv")
                continue
            cmd = cfg.get("command", "")
            args_val = cfg.get("args", [])
            # Hardening belt-and-braces with `env` below: a malformed
            # `command`/`args` (non-str command, a bare string `args` --
            # silently expanded CHARACTER BY CHARACTER by `list("...")` --
            # or a list with a non-str member) is THIS server's problem, not
            # the whole bridge's. Before this check, `_resolve` raised a bare
            # TypeError straight out of `_build`/`__init__`, killing every
            # already-resolved sibling server (one hand-edit typo took down
            # rag/arsenal/replay/memory/capabilities/hackerone/cve too).
            if (not isinstance(cmd, str) or not isinstance(args_val, list)
                    or any(not isinstance(a, str) for a in args_val)):
                _log.warning(f"mcp_bridge: skipping '{name}' (malformed command/args)")
                self._emit_skip(name, "malformed-argv")
                continue
            argv = [cmd] + args_val
            resolved = [_resolve(t, self._env) for t in argv]
            if any(r is None for r in resolved) or not resolved[0]:
                _log.warning(f"mcp_bridge: skipping '{name}' (unresolved env/command)")
                self._emit_skip(name, "unresolved-command")
                continue
            env_cfg = cfg.get("env", {}) or {}
            # A malformed `env` block (not a dict, or a key/value that isn't a
            # plain string — a JSON number/null/list, an easy hand-edit typo) is
            # THIS server's problem, not the whole bridge's: skip just this
            # server rather than let .items()/_resolve raise out of __init__ and
            # take down every already-resolved sibling (cve.env.NVD_API_KEY=8080
            # must not cost rag/arsenal/replay/memory/capabilities/hackerone too).
            if not isinstance(env_cfg, dict) or any(
                not isinstance(k, str) or not isinstance(v, str)
                for k, v in env_cfg.items()
            ):
                _log.warning(f"mcp_bridge: skipping '{name}' (malformed env block)")
                self._emit_skip(name, "malformed-env")
                continue
            resolved_env = {k: _resolve(v, self._env) for k, v in env_cfg.items()}
            if any(v is None for v in resolved_env.values()):
                _log.warning(f"mcp_bridge: skipping '{name}' (unresolved env var)")
                self._emit_skip(name, "unresolved-env")
                continue
            # Registry env wins over the inherited value of the same name, but
            # rooting is applied last so the import root stays on PYTHONPATH no
            # matter what the registry or inherited env set. The BASE env is
            # re-read from the live process (`os.environ`) at every spawn --
            # including a fault respawn, possibly hours into a run -- when this
            # bridge was built without an explicit `env` (the production path):
            # a frozen base_env snapshot taken at construction would never see
            # AMATERASU_EVENTS_FILE/AMATERASU_APEX_DIR/AMATERASU_RUN_ID, which
            # orchestrator.run() exports AFTER the provider/bridge is built
            # (_make_provider precedes those exports). A caller-supplied `env`
            # (every test) stays frozen/deterministic, matching prior behavior.
            # Finish task 1 (redesign-mcproot.md): "every spawn" now genuinely
            # includes the FIRST one too. `_SessionPool`'s real members fill
            # lazily (first `call_tool`, not construction), and `_env_fn` is
            # whatever runs that first spawn -- which happens well inside
            # `run()`, after the three exports above. Only the one disposable
            # probe session `_SessionPool.list_tools()` spawns right here, at
            # build time, is still pre-export -- and it is read-only tool
            # discovery, closed immediately, never a long-lived member.
            if self._env_is_live:
                def _env_fn(_overlay=resolved_env):
                    return ensure_import_root_env(_merge_env(os.environ, _overlay))
            else:
                _frozen = ensure_import_root_env(_merge_env(self._env, resolved_env))

                def _env_fn(_frozen=_frozen):
                    return _frozen
            timeout = _call_timeout_for(name)
            # Arsenal is hit concurrently by a width>1 wave and holds the lock for a
            # whole slow tool call; give it a pool of independent sessions. Every
            # other server stays a pool of 1 (behavior identical to a bare session).
            pool_size = ARSENAL_SESSION_POOL_SIZE if name == "arsenal" else 1
            try:
                session = _SessionPool(self._spawn, resolved,
                                       size=pool_size, timeout=timeout,
                                       event_log=self._event_log, name=name,
                                       env_fn=_env_fn, cwd=self._spawn_cwd)
                tools = session.list_tools()
            except Exception as exc:                  # spawn/list failed -> skip
                _log.warning(f"mcp_bridge: skipping '{name}' ({exc})")
                self._emit_skip(name, "spawn-failed", extra={"exc": str(exc)[:120]})
                continue
            self._sessions[name] = session
            for t in tools:
                fq = f"mcp__{name}__{t['name']}"
                if not _tool_allowed(fq, self._allowed):
                    continue
                self._index[fq] = (name, t["name"])
                self._schemas.append({
                    "type": "function",
                    "function": {
                        "name": fq,
                        "description": t.get("description", ""),
                        "parameters": t.get("inputSchema",
                                            {"type": "object", "properties": {}}),
                    },
                })

    def close(self) -> None:
        """Close all active sessions and clear the sessions dict."""
        for session in self._sessions.values():
            if getattr(session, "close", None) is not None:
                session.close()
        self._sessions.clear()

    def schemas(self) -> list[dict]:
        return list(self._schemas)

    def has(self, name: str) -> bool:
        return name in self._index

    def resolve(self, name: str) -> str | None:
        """Best-effort correction for a near-miss tool name. The fq form is
        'mcp__{server}__{tool}'; when a tool's own name already starts with
        (or equals) its server's name — 'rag'/'rag_search', 'replay'/'replay'
        — a weaker model tends to collapse the pair and drop the server
        segment entirely, e.g. 'mcp__rag__rag_search' -> 'mcp__rag_search',
        'mcp__replay__replay' -> 'mcp__replay'. Builds the two collapsed forms
        each registered tool could plausibly be mistyped as (server segment
        dropped; single underscore instead of double) and returns the real fq
        name ONLY on an exact, unambiguous match against one of those forms —
        never a fuzzy/partial one, since misrouting to the wrong tool can
        trigger a mutating call. Returns None if the name is already valid,
        unrecognized, or ambiguous (2+ registered tools collapse the same way).

        A second, distinct guess (confirmed live, 2026-10-18: 53 identical
        failures in one trip.com run, every one `ok: false, result_len: 45`
        — the error string itself, a fully wasted turn each time) keeps the
        correct 'mcp__{server}__' separator but drops the TOOL's own
        '{server}_' prefix instead: 'mcp__rag__rag_search' -> 'mcp__rag__search'.
        Caught the same way — exact, unambiguous reconstruction only."""
        if name in self._index:
            return None
        hits: set[str] = set()
        for fq, (server, tool) in self._index.items():
            if name in (f"mcp__{tool}", f"mcp__{server}_{tool}"):
                hits.add(fq)
        parts = name.split("__", 2)
        if len(parts) == 3 and parts[0] == "mcp":
            guessed_server, suffix = parts[1], parts[2]
            for fq, (server, tool) in self._index.items():
                if server == guessed_server and tool == f"{server}_{suffix}":
                    hits.add(fq)
        return next(iter(hits)) if len(hits) == 1 else None

    def call(self, name: str, args: dict) -> str:
        if name not in self._index:
            return f"ERROR: unknown MCP tool '{name}'"
        server, tool = self._index[name]
        from amaterasu.agent.config import MCP_CALL_RETRIES
        last = None
        # One wall-clock budget for the whole call. Retry COUNT alone let arsenal's
        # 420s read run three times back to back (21 min) while holding the session
        # lock every sibling hunt thread needs.
        started = time.monotonic()
        for attempt in range(MCP_CALL_RETRIES + 1):
            try:
                result = self._sessions[server].call_tool(tool, args)
                # Chrome leaves JS dialogs open; drain one before the NEXT call can be
                # wedged by it (parity with CDPBackend._guard_dialog). handle_dialog
                # itself is excluded so the drain never recurses.
                if server == "chrome" and tool != "handle_dialog":
                    _dismiss_chrome_dialog(self._sessions[server], result)
                return result
            except McpBusy as exc:
                # An occupied server is not a flaky one — retrying lengthens the
                # very queue that caused the wait.
                return f"ERROR: MCP call failed ({exc})"
            except Exception as exc:
                last = exc
                # Only retry TRANSIENT failures (slow server, dropped transport).
                # A deterministic error (bad args, KeyError) fails fast — retrying
                # would just re-issue the (possibly mutating) JSON-RPC for nothing.
                retryable = isinstance(exc, (TimeoutError, ConnectionError,
                                             BrokenPipeError, OSError))
                # Count the pending backoff AND the next attempt's own worst-case
                # duration against the budget, not just the backoff — otherwise
                # this check is toothless for a long-timeout server. Confirmed
                # live (2026-10-19 telemetry audit): a single arsenal sqlmap call
                # ran 2 full 420s attempts back to back (841s total) before this
                # check finally blocked a 3rd, because it only looked at
                # elapsed+backoff — a 420s attempt that already blew way past the
                # 480s MCP_CALL_BUDGET on its own was never caught BEFORE being
                # retried. Using the session's own per-attempt ceiling here makes
                # the budget an honest ceiling for a long-timeout server (arsenal:
                # one 420s attempt, no retry, budget=480) while still letting a
                # short-timeout server's genuine transient blip retry and recover
                # (generic MCP_CALL_TIMEOUT=90s: comfortably retries under the
                # same 480s budget).
                next_attempt_cost = getattr(self._sessions.get(server), "_timeout", 0) or 0
                pending = MCP_RETRY_BACKOFF * (2 ** attempt) + next_attempt_cost
                if time.monotonic() - started + pending >= MCP_CALL_BUDGET:
                    break
                if retryable and attempt < MCP_CALL_RETRIES:
                    if self._event_log is not None:
                        self._event_log.emit("mcp_retry",
                                             detail={"server": server, "tool": tool,
                                                     "attempt": attempt + 1,
                                                     "reason": str(exc)[:120]})
                    time.sleep(MCP_RETRY_BACKOFF * (2 ** attempt))
                    continue
                break
        return f"ERROR: MCP call failed ({last})"
