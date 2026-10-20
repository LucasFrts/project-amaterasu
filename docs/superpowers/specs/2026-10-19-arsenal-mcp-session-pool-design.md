# Arsenal MCP Session-Pool — Design

**Date:** 2026-10-19
**Author:** amaterasu-9c (TASK 2, assigned by amaterasu-cf; approved by user)
**Branch:** `feat/task2-mcp-pool`
**Status:** design — awaiting build

## Intent & Why

A width>1 hunt wave (`HUNT_WAVE_WIDTH=4`, `config.py`) runs 4 concurrent hunt
threads that **all share ONE arsenal MCP session**. A JSON-RPC exchange over that
one stdio pair is serialized by a single `threading.Lock` (`McpStdioSession._lock`,
`agent/deepseek/mcp_bridge.py:63`) with a `MCP_LOCK_WAIT=150s` bounded acquire.
Arsenal's per-tool read cap is `ARSENAL_MCP_CALL_TIMEOUT=420s`, so **one slow tool
holds the lock for up to 420s while the other three sibling threads block out at
150s and raise `McpBusy`** (live: katana 150s on JuiceShop; ~20% of wall-time
lost to these stalls).

Fix: give the arsenal server a **pool of N independent sessions** (own
subprocess / stdio / lock each) instead of one. A wave thread checks a session
out of the pool, uses it, and returns it — a `queue.Queue` gives natural
backpressure in place of the lock-wait-then-McpBusy. Arsenal's MCP server is
**stateless per call** (every tool routes through `arsenal.runner.run_tool`, which
re-reads scope, recomputes egress, and spawns a fresh `docker exec` —
`arsenal/runner.py`), so N sessions never fight shared server state.

## Goals

1. Replace the single shared arsenal session with a pool of N sessions; a width-4
   wave no longer serializes arsenal calls through one lock, so sibling threads
   stop timing out at 150s with `McpBusy`.
2. A new knob `ARSENAL_SESSION_POOL_SIZE` (`config.py`), plus an invariant test
   tying it to `HUNT_WAVE_WIDTH` (mirrors `arsenal/tests/test_pool_size_invariant.py`
   which ties egress `POOL_SIZE` to the compose service count).
3. Keep every existing behavior: tool schemas, allowed-tools filtering, the
   per-call retry/budget logic (`McpBridge.call`), `close()`, and the `McpBusy`
   semantics (backpressure still bounded, never an unbounded park).

## Non-Goals / Anti-Goals

- **Not 4× throughput.** The ONE Kali container + egress `POOL_SIZE=3`
  (`arsenal/egress/config.py`) cap real concurrency: concurrent `docker exec`s
  don't serialize but share the container's CPU/net and 3 egress exits. Pooling
  removes the **lock stalls**, not the physical ceiling. Size the pool to that
  ceiling (default 4 = `HUNT_WAVE_WIDTH`, so every wave thread can hold one
  arsenal session at once); the expectation set in docs/telemetry is "no more
  150s `McpBusy`," not linear speedup.
- **Not a rewrite of `McpStdioSession`.** The session class is unchanged; the pool
  wraps N of them.
- **Not pooling for correctness of stateful servers.** Safe ONLY because arsenal
  is stateless per call (verified: no module-global container handle / scope
  cache in `arsenal_mcp_server` / `runner.run_tool`). Generic servers (memory,
  replay, rag) keep a pool size of 1 — same concurrency as today, PLUS
  respawn-on-fault now also protects them (a latent improvement: a timed-out
  memory/replay/rag session is replaced, not reused desynced). Safe because those
  servers are disk-backed / stateless-per-call; a future STATEFUL pool-of-1 server
  would lose in-process state on a transient fault — do not add one without
  revisiting this.
- **Anti-goal:** an unbounded checkout wait that re-introduces the parked-sibling
  hang `MCP_LOCK_WAIT` was added to prevent. Checkout is bounded by
  `MCP_LOCK_WAIT`; exhausting it raises `McpBusy` exactly as today.

## Constraints (grounded in main @ `c5f94e7`)

- `McpBridge._sessions: dict[str, session]` — one entry per server, built in
  `_build` (`mcp_bridge.py:~199`), consumed in `call` as
  `self._sessions[server].call_tool(tool, args)` (`:274`), closed in `close`
  (`:216` loops `_sessions.values()`).
- `McpStdioSession.__init__(argv, *, timeout)` spawns the Popen + runs
  `initialize`; exposes `call_tool`, `list_tools`, `close`, and the `_timeout`
  attribute that `call`'s retry-budget reads
  (`getattr(self._sessions.get(server), "_timeout", 0)`, `:300`). The pool MUST
  expose a `_timeout` attribute too, or the retry budget silently reads 0 and the
  toothless-retry bug ([[project_mcp_call_budget_toothless_retry]]) regresses.
- `_build` calls `session.list_tools()` once per server to assemble `_schemas` /
  `_index`. With a pool, build schemas from ONE member session (the tool list is
  identical across pool members — same argv).
- Timeout per server: `ARSENAL_MCP_CALL_TIMEOUT` for `arsenal`, else
  `MCP_CALL_TIMEOUT` (`:193`). Each pool session keeps its server's timeout.
- `spawn` is injectable (`self._spawn`, default `McpStdioSession`) — tests pass a
  fake. The pool must thread `spawn` through so `--mock`/tests stay honest.

## The How — decided

### `_SessionPool` (new, in `mcp_bridge.py`)

A thin wrapper holding N sessions in a `queue.Queue`, presenting the SAME surface
the bridge calls on a session (`call_tool`, `list_tools`, `close`, `_timeout`):

- `__init__(spawn, argv, *, size, timeout)` — spawn `size` sessions, put each on
  a `queue.Queue(maxsize=size)`. Keep a list of all members for `close`. Set
  `self._timeout = timeout` (the per-attempt ceiling the bridge's retry-budget
  reads). If `size == 1`, behavior is identical to a bare session (single member).
- `call_tool(tool, args)` — `sess = self._q.get(timeout=MCP_LOCK_WAIT)` (bounded
  checkout; on `queue.Empty` raise `McpBusy` with the same message shape as the
  lock-wait path), then `try: return sess.call_tool(tool, args) finally:
  self._q.put(sess)`. A FAULTED session is NOT re-queued: a timed-out arsenal
  call desyncs its stdio (the late JSON-RPC reply poisons the next caller), so it
  is closed and replaced by a fresh session (respawn-on-fault — PHASE 1 per
  builder-check #1; without it the pool degrades to N-1 on every slow tool).
- `list_tools()` — check out one member, list, return it.
- `close()` — close every member (drain the queue + the members list).

`McpStdioSession` already raises `McpBusy` on lock timeout; the pool raises the
same on checkout timeout, so `McpBridge.call`'s `except McpBusy` branch is
unchanged.

### `McpBridge._build` wiring

For each server, choose a pool size: `ARSENAL_SESSION_POOL_SIZE` when
`name == "arsenal"`, else `1`. Spawn a `_SessionPool(self._spawn, resolved,
size=pool_size, timeout=timeout)`; call `pool.list_tools()` once for schemas;
store `self._sessions[name] = pool`. Everything downstream (`call`, `close`,
retry-budget `_timeout`) works through the pool unchanged.

Fail-open: if spawning any member raises, fall back to the smallest working pool
(≥1) or skip the server exactly as today (`_build`'s existing try/except per
server). A server that can't spawn even one session is skipped as now.

### Config

`ARSENAL_SESSION_POOL_SIZE = 4` in `config.py` (default = `HUNT_WAVE_WIDTH`, so
each wave thread can hold one arsenal session; the container/egress ceiling, not
the lock, becomes the limit). One line of rationale in the comment: sized to the
wave width / egress ceiling, not for linear speedup.

## What's left to the builder

- (RESOLVED by builder-check #1: respawn-on-fault ships in Phase 1 — a timed-out
  session is poisoned, so closed+replaced, never re-queued.)
- Exact `McpBusy` message text on checkout timeout (keep it recognizably the same
  class/shape as the lock-wait message).
- Whether to also pool other slow servers later (out of scope; default size 1).

## Testing

- Unit: `_SessionPool` with a fake spawn — N fake sessions; `call_tool` checks one
  out and returns it (a counter proves a 2nd concurrent call gets a DIFFERENT
  member while the first is in flight); `close` closes all N.
- Unit: checkout exhaustion — a pool of size 1 with one call "in flight" (held)
  → a second `call_tool` raises `McpBusy` within ~`MCP_LOCK_WAIT` (use a short
  patched wait in the test), not an unbounded hang.
- Unit: `_timeout` is exposed on the pool and equals the server's timeout (guards
  the retry-budget regression).
- Unit: `McpBridge._build` gives `arsenal` a pool of `ARSENAL_SESSION_POOL_SIZE`
  and a generic server a pool of 1; `schemas()`/`_index` identical to today
  (built from one member).
- Unit: `McpBridge.call` still routes to `call_tool`, still returns the retry/
  budget error strings, `McpBusy` still short-circuits (no retry).
- Invariant test (`arsenal/tests/` or `agent/tests/`): a test tying
  `ARSENAL_SESSION_POOL_SIZE` to `HUNT_WAVE_WIDTH` (fail loudly on drift), mirror
  of `test_pool_size_invariant.py`.
- Regression: the existing `mcp_bridge` tests stay green (schemas, allowed-tools
  filter, retry/budget, toothless-retry guard).

## Safety

No change to scope/egress/ROE: the arsenal MCP server still routes every tool
through `runner.run_tool` (scope re-read, egress recomputed, fresh docker exec)
per call. The pool only changes how many stdio sessions front that stateless
server. `EXPOSED` allowlist + arg-policy are untouched.
