# SP3 Slice 4b — Real egress send_fn + replay MCP tool + skill — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the replay engine reach the network safely and reach the hunt agent: a leak-guarded egress-proxied `send_fn` (the live transport the 4a sweep and the tool both use) and a `replay` / `replay_race` MCP tool + `idor-replay` skill (the mid-hunt operational-autonomy path).

**Architecture:** `replay.build_send_fn` returns a `send_fn(method,url,headers,body)->{status,headers,body}` that routes through the egress proxy (`127.0.0.1:8888`) via `httpx`; it verifies at build time that the proxy's exit IP differs from the host IP (reusing `browser.egress_leak_ok`) and, on any leak/error, returns a **refusing** send_fn (fail-closed). A concurrency bound caps total simultaneous replay threads. `agent/mcp/replay_mcp_server.py` (FastMCP, mirroring `arsenal_mcp_server.py`) exposes `replay` + `replay_race`, each building the real send_fn, loading the AuthContext + scope, and railing mutating requests behind a required `justification`. All live I/O (httpx, MCP stdio) is behind injected seams so the logic is offline-testable; the end-to-end live path is a deferred smoke check.

**Tech Stack:** Python 3, pytest, `httpx` 0.28 (installed), `mcp.server.fastmcp.FastMCP`. Builds on `agent/replay.py` (slices 2-4a), `agent/browser.py` (egress leak-test), `agent/session.py`, `agent/scope_gate.py`, `agent/config.py`.

## Global Constraints

- **Package rooting:** imports are `amaterasu.agent.*`. Tests run **from inside the repo** (`cd amaterasu && python3 -m pytest agent/tests/...`); `conftest.py` roots imports — no `PYTHONPATH`.
- **Fail-closed egress (MANDATORY):** `build_send_fn` must NOT send real traffic unless the proxy's exit IP is verified non-empty and different from the host IP. Any leak, unset proxy, or verify error ⇒ the returned send_fn refuses every call (`{"status":0,"refused":"egress-leak"}`). Reuse `browser.egress_leak_ok` (already fail-closed).
- **Mutating requests railed:** a non-idempotent method (`config.NON_IDEMPOTENT_METHODS`) or ANY race requires a non-empty `justification` in the MCP tool; without it the tool refuses BEFORE building the send_fn or touching the network. This mirrors `arsenal_mcp_server`'s aggressive-tool gate.
- **Gates reused:** every replay still routes through `replay.replay`/`burst`/`cross_burst` (slices 2-4a), so the scope + destructive gates already apply. The MCP tool loads scope from env (`AMATERASU_SCOPE`, comma patterns) — empty ⇒ `ScopeGate([])` denies everything (fail-closed).
- **Determinism in tests:** `build_send_fn` takes injected `http_fn` / `ip_fn` seams; the MCP gating tests exercise the refuse-before-network paths and the tool registration/schema — NO real httpx or MCP stdio in the suite. The live end-to-end is a documented deferred smoke.
- **Bounded output:** the MCP tool caps response bodies (snippet) and drops the per-shot `statuses` list, so a big response can't balloon the transcript (mirrors arsenal `_summarize`).
- **Constants, not env (tunables):** `REPLAY_HTTP_TIMEOUT`, `REPLAY_MAX_CONCURRENCY` in `config.py`. (Scope/apex-dir are runtime env the orchestrator sets, not tunables.)
- **Spec:** `docs/superpowers/specs/2026-07-07-sp3-stateful-replay-harness-design.md` §4.6 (tool) and §5 (safety/egress).

---

### Task 1: `build_send_fn` (egress transport) + concurrency bound

**Files:**
- Modify: `agent/config.py` (add `REPLAY_HTTP_TIMEOUT`, `REPLAY_MAX_CONCURRENCY` in the SP3 §4.5 block)
- Modify: `agent/replay.py` (add `build_send_fn`, `_httpx_send`, `_default_ip_fn`, `_worker_count`; bound `_default_executor`)
- Test: `agent/tests/test_send_fn.py` (create)

**Interfaces:**
- Consumes: `browser.egress_leak_ok`, `browser._first_ip`, `browser._host_ip`,
  `browser.BROWSER_PROXY_URL`, `arsenal.egress.config.EGRESS_IP_ECHO_URL`,
  `config.REPLAY_HTTP_TIMEOUT`/`REPLAY_MAX_CONCURRENCY`.
- Produces:
  - `replay.build_send_fn(*, proxy_url=None, timeout=None, http_fn=None, ip_fn=None,
    verify_egress=True) -> callable` — the egress-proxied, leak-guarded send_fn.
    `http_fn(method,url,headers,body)->resp` and `ip_fn()->(proxy_ip,host_ip)` are
    injected seams (default: httpx).
  - `replay._worker_count(n:int) -> int` — `min(max(1,n), REPLAY_MAX_CONCURRENCY)`.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_send_fn.py`:

```python
from amaterasu.agent import replay


def _http_ok(method, url, headers, body):
    return {"status": 200, "headers": {"x": "1"}, "body": "hello"}


def test_build_send_fn_refuses_on_egress_leak():
    # proxy exit IP == host IP -> leak -> refusing send_fn (fail-closed)
    sf = replay.build_send_fn(http_fn=_http_ok, ip_fn=lambda: ("1.2.3.4", "1.2.3.4"))
    out = sf("GET", "https://x.test/a", {}, None)
    assert out["refused"] == "egress-leak" and out["status"] == 0


def test_build_send_fn_sends_when_egress_clean():
    sf = replay.build_send_fn(http_fn=_http_ok, ip_fn=lambda: ("9.9.9.9", "1.2.3.4"))
    out = sf("GET", "https://x.test/a", {}, None)
    assert out["status"] == 200 and out["body"] == "hello"


def test_build_send_fn_send_error_is_refused_not_raised():
    def boom(method, url, headers, body):
        raise RuntimeError("conn reset")
    sf = replay.build_send_fn(http_fn=boom, ip_fn=lambda: ("9.9.9.9", "1.2.3.4"))
    out = sf("POST", "https://x.test/a", {}, "b")
    assert out["status"] == 0 and out["refused"].startswith("send-error")


def test_build_send_fn_skip_verify():
    sf = replay.build_send_fn(http_fn=_http_ok, verify_egress=False)
    assert sf("GET", "https://x.test/a", {}, None)["status"] == 200


def test_worker_count_capped():
    from amaterasu.agent.config import REPLAY_MAX_CONCURRENCY
    assert replay._worker_count(1000) == REPLAY_MAX_CONCURRENCY
    assert replay._worker_count(1) == 1


def test_default_executor_runs_all_over_cap():
    # more shots than the concurrency cap -> still all run, order preserved
    shots = [(lambda i=i: i) for i in range(30)]
    assert replay._default_executor(shots, timeout=5) == list(range(30))
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_send_fn.py -v`
Expected: FAIL — `has no attribute 'build_send_fn'`.

- [ ] **Step 3: Add config constants**

In `agent/config.py`, in the SP3 §4.5 block after `SEQUENCE_MAX_STEPS`:

```python
REPLAY_HTTP_TIMEOUT = 20        # seconds, per replayed request through the egress proxy
REPLAY_MAX_CONCURRENCY = 8      # global cap on simultaneous replay threads
```

- [ ] **Step 4: Implement in `agent/replay.py`**

Add to the imports: `import threading` and
`from amaterasu.agent.config import REPLAY_HTTP_TIMEOUT, REPLAY_MAX_CONCURRENCY`
(extend the existing config import line). Append:

```python
# ── SP3 §4.6 real egress transport ────────────────────────────────────────────

def _default_proxy_url() -> str:
    from amaterasu.agent import browser as B
    return B.BROWSER_PROXY_URL


def _httpx_send(proxy_url, timeout):
    def fn(method, url, headers, body):
        import httpx
        content = body.encode() if isinstance(body, str) else body
        with httpx.Client(proxy=proxy_url, timeout=timeout, verify=True,
                          follow_redirects=False) as c:
            r = c.request(method.upper(), url, headers=(headers or None),
                          content=content)
            return {"status": r.status_code, "headers": dict(r.headers), "body": r.text}
    return fn


def _default_ip_fn(proxy_url, timeout):
    def fn():
        import httpx
        from amaterasu.agent import browser as B
        from amaterasu.arsenal.egress.config import EGRESS_IP_ECHO_URL
        with httpx.Client(proxy=proxy_url, timeout=timeout) as c:
            proxy_ip = B._first_ip(c.get(EGRESS_IP_ECHO_URL).text)
        return proxy_ip, B._host_ip()
    return fn


def build_send_fn(*, proxy_url=None, timeout=None, http_fn=None, ip_fn=None,
                  verify_egress=True):
    """A send_fn(method,url,headers,body)->{status,headers,body} routed through the
    egress proxy. FAIL-CLOSED: if the proxy's exit IP can't be verified different
    from the host IP, every call is refused ({"status":0,"refused":"egress-leak"}).
    http_fn/ip_fn are injected seams (default httpx)."""
    proxy_url = proxy_url or _default_proxy_url()
    timeout = REPLAY_HTTP_TIMEOUT if timeout is None else timeout
    http_fn = http_fn or _httpx_send(proxy_url, timeout)
    if verify_egress:
        from amaterasu.agent.browser import egress_leak_ok
        try:
            proxy_ip, host_ip = (ip_fn or _default_ip_fn(proxy_url, timeout))()
        except Exception:
            proxy_ip = host_ip = ""
        if not egress_leak_ok(proxy_ip, host_ip):
            def _refuse(method, url, headers, body):
                return {"status": 0, "headers": {}, "body": "", "refused": "egress-leak"}
            return _refuse

    def send_fn(method, url, headers, body):
        try:
            return http_fn(method, url, headers, body)
        except Exception as exc:
            return {"status": 0, "headers": {}, "body": "",
                    "refused": f"send-error:{exc!r}"[:120]}
    return send_fn
```

Add the concurrency cap. Add near the executor:

```python
def _worker_count(n: int) -> int:
    return min(max(1, n), REPLAY_MAX_CONCURRENCY)


_CONCURRENCY = threading.BoundedSemaphore(REPLAY_MAX_CONCURRENCY)
```

In `_default_executor`, change the pool sizing + guard each shot with the shared
semaphore (so simultaneous bursts across the process can't exceed the global cap):

```python
def _default_executor(shots: list, *, timeout) -> list:
    """... (unchanged docstring) ..."""
    from concurrent.futures import ThreadPoolExecutor, wait
    def _guarded(s):
        def g():
            with _CONCURRENCY:
                return s()
        return g
    ex = ThreadPoolExecutor(max_workers=_worker_count(len(shots)))
    try:
        futs = [ex.submit(_guarded(s)) for s in shots]
        wait(futs, timeout=timeout)
        out: list = []
        for f in futs:
            if f.done() and not f.cancelled():
                try:
                    out.append(f.result())
                except Exception:
                    out.append(None)
            else:
                out.append(None)
        return out
    finally:
        ex.shutdown(wait=False, cancel_futures=True)
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_send_fn.py agent/tests/test_race.py -v`
Expected: all pass (6 new + the slice-3 race tests still green — the cap doesn't drop shots).

- [ ] **Step 6: Commit**

```bash
git add agent/config.py agent/replay.py agent/tests/test_send_fn.py
git commit -m "feat(sp3): build_send_fn — leak-guarded egress transport + concurrency bound"
```

---

### Task 2: `replay` MCP server + registry

**Files:**
- Create: `agent/mcp/replay_mcp_server.py`
- Modify: `agent/mcp/amaterasu-mcp.json` (register `replay`)
- Test: `agent/tests/test_replay_mcp_registration.py` (create)

**Interfaces:**
- Consumes: `replay.build_send_fn`/`replay`/`burst`/`cross_burst` (Task 1 + slices
  2-3), `session.load`, `scope_gate.ScopeGate`, `config.NON_IDEMPOTENT_METHODS`.
- Produces:
  - `replay_mcp_server.mcp` (FastMCP "amaterasu-replay") with tools `replay` and
    `replay_race`.
  - `replay_mcp_server.registered_tool_names() -> list[str]`.
  - `replay_mcp_server.replay(...)` / `.replay_race(...)` (the tool callables) —
    refuse mutating/race without a `justification` BEFORE any network.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_replay_mcp_registration.py`:

```python
import amaterasu.agent.mcp.replay_mcp_server as srv


def test_tools_registered():
    names = set(srv.registered_tool_names())
    assert "replay" in names and "replay_race" in names


def test_replay_race_requires_justification_in_schema():
    import asyncio
    tools = {t.name: t for t in asyncio.run(srv.mcp.list_tools())}
    schema = tools["replay_race"].inputSchema
    assert "justification" in schema.get("required", [])


def test_mutating_replay_without_justification_refused_no_network(monkeypatch):
    # a POST without justification must refuse BEFORE build_send_fn (no network).
    # Test the plain impl (_replay) — always callable regardless of how FastMCP
    # wraps the decorated tool.
    def _boom(*a, **k):
        raise AssertionError("build_send_fn must not be called")
    monkeypatch.setattr(srv.replay_mod, "build_send_fn", _boom)
    out = srv._replay(url="https://x.test/a", method="POST", justification="")
    assert out["refused"] == "mutating-needs-justification"


def test_race_without_justification_refused_no_network(monkeypatch):
    monkeypatch.setattr(srv.replay_mod, "build_send_fn",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("no net")))
    out = srv._replay_race(url="https://x.test/a", method="POST", justification="")
    assert out["refused"] == "race-needs-justification"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_replay_mcp_registration.py -v`
Expected: FAIL — `No module named 'amaterasu.agent.mcp.replay_mcp_server'`.

- [ ] **Step 3: Implement `agent/mcp/replay_mcp_server.py`**

```python
"""MCP server exposing the SP3 replay engine to the hunt agent (operational-autonomy
path). Every tool routes through replay.replay/burst/cross_burst, so the scope +
destructive gates apply by construction; the transport is the leak-guarded egress
send_fn. Mutating requests are railed behind a required justification. Output is
bounded HERE so a big response can't balloon the transcript."""
from __future__ import annotations

import os

from mcp.server.fastmcp import FastMCP

from amaterasu.agent import replay as replay_mod
from amaterasu.agent import session as session_mod
from amaterasu.agent.config import NON_IDEMPOTENT_METHODS
from amaterasu.agent.scope_gate import ScopeGate

mcp = FastMCP("amaterasu-replay")


def _scope_gate() -> ScopeGate:
    pats = [p.strip() for p in os.environ.get("AMATERASU_SCOPE", "").split(",")
            if p.strip()]
    return ScopeGate(pats)          # empty -> denies everything (fail-closed)


def _apex_dir() -> str:
    return os.environ.get("AMATERASU_APEX_DIR", "")


def _identity(name: str):
    if not name or name == "none":
        return None
    return session_mod.load(_apex_dir(), name)


def _bounded(resp: dict) -> dict:
    body = str((resp or {}).get("body", "") or "")
    return {"status": (resp or {}).get("status"), "len": len(body),
            "body_snippet": body[:1000], "refused": (resp or {}).get("refused")}


# The tool LOGIC lives in plain _replay/_replay_race (always callable + unit-testable);
# the @mcp.tool wrappers below just expose them with the schema-bearing signature.

def _replay(url, method="GET", as_identity="none", headers=None, body=None,
            justification=""):
    mutating = method.upper() in NON_IDEMPOTENT_METHODS
    if mutating and not justification.strip():
        return {"refused": "mutating-needs-justification"}
    inst = {"method": method, "url": url, "headers": headers or {}, "body": body}
    send_fn = replay_mod.build_send_fn()
    resp = replay_mod.replay(inst, identity=_identity(as_identity),
                             scope_gate=_scope_gate(), send_fn=send_fn,
                             confirm=mutating)
    return _bounded(resp)


def _replay_race(url, method, justification, mode="burst", n=None,
                 as_identity="none", other_identity="none", headers=None, body=None):
    if not justification.strip():
        return {"refused": "race-needs-justification"}
    inst = {"method": method, "url": url, "headers": headers or {}, "body": body}
    gate = _scope_gate()
    send_fn = replay_mod.build_send_fn()
    if mode == "cross":
        v = replay_mod.cross_burst(inst, owner_identity=_identity(as_identity),
                                   other_identity=_identity(other_identity),
                                   scope_gate=gate, send_fn=send_fn, n=n, confirm=True)
    else:
        v = replay_mod.burst(inst, identity=_identity(as_identity), scope_gate=gate,
                             send_fn=send_fn, n=n, confirm=True)
    v.pop("statuses", None)          # bound output
    return v


@mcp.tool()
def replay(url: str, method: str = "GET", as_identity: str = "none",
           headers: dict | None = None, body: str | None = None,
           justification: str = "") -> dict:
    """Replay ONE request as a chosen AuthContext (as_identity = a saved session
    name, or "none" for unauth). Egress-proxied + scope-gated. A mutating method
    (POST/PUT/DELETE/PATCH) requires a justification (why this lead needs it)."""
    return _replay(url, method=method, as_identity=as_identity, headers=headers,
                   body=body, justification=justification)


@mcp.tool()
def replay_race(url: str, method: str, justification: str, mode: str = "burst",
                n: int | None = None, as_identity: str = "none",
                other_identity: str = "none", headers: dict | None = None,
                body: str | None = None) -> dict:
    """Fire a race: mode="burst" (N copies as one identity) or "cross" (alternating
    two identities). ALWAYS mutating — a justification is required. Signal = more
    successes than allowed (double-spend / limited-resource race)."""
    return _replay_race(url, method, justification, mode=mode, n=n,
                        as_identity=as_identity, other_identity=other_identity,
                        headers=headers, body=body)


def registered_tool_names() -> list[str]:
    import asyncio
    return [t.name for t in asyncio.run(mcp.list_tools())]


if __name__ == "__main__":
    mcp.run()
```

- [ ] **Step 4: Register in `agent/mcp/amaterasu-mcp.json`**

Add a `"replay"` entry to `mcpServers` (after `"arsenal"`):

```json
    "replay": {
      "command": "python3",
      "args": ["-m", "amaterasu.agent.mcp.replay_mcp_server"]
    },
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_replay_mcp_registration.py -v`
Expected: 4 passed.

- [ ] **Step 6: Commit**

```bash
git add agent/mcp/replay_mcp_server.py agent/mcp/amaterasu-mcp.json agent/tests/test_replay_mcp_registration.py
git commit -m "feat(sp3): replay MCP server (replay/replay_race) + registry — justification-railed"
```

---

### Task 3: `idor-replay` skill + full suite

**Files:**
- Create: `skills/idor-replay/SKILL.md`
- Test: (none new — verify the full suite is green)

**Interfaces:**
- Consumes: the `replay` / `replay_race` MCP tools (Task 2).
- Produces: a hunt skill documenting when/how the agent drives them.

- [ ] **Step 1: Write the skill**

Create `skills/idor-replay/SKILL.md`:

```markdown
---
name: idor-replay
description: Use when hunting an authenticated surface and you hold a concrete object-scoped request (a captured or observed XHR/fetch with a real object id in the path/params). Replay it as a second account or unauthenticated to test IDOR/BAC, or fire a race to test double-spend / limited-resource abuse. Requires >=1 saved AuthContext for the apex.
---

# IDOR / BAC / race replay

You have a concrete request that references an object you own (e.g.
`GET /api/orders/8412`). Test whether another account — or nobody — can reach it,
and whether a state-changing action races.

## Tools (MCP `replay` server)

- **`replay(url, method, as_identity, headers, body, justification)`** — replay one
  request as `as_identity` (a saved AuthContext name, or `"none"` for unauth).
  Returns `{status, len, body_snippet, refused}`. A mutating method
  (POST/PUT/DELETE/PATCH) requires a `justification`.
- **`replay_race(url, method, justification, mode, n, as_identity, other_identity)`**
  — `mode="burst"` fires N copies as one identity (double-spend); `mode="cross"`
  alternates two identities (two-user race). Always requires a `justification`.

## Method

1. **Confirm you own it.** Note the object id and your account's baseline response.
2. **Cross-account read:** `replay(url, as_identity="userB")`. Compare its
   `body_snippet` to your own baseline. Same object + 200 = candidate IDOR. A
   different object or 401/403/404 = properly isolated.
3. **Missing-auth:** `replay(url, as_identity="none")`. 200 with the object = BAC.
4. **Race (state-changing only):** `replay_race(url, "POST", justification="…",
   mode="burst")`. `signal: true` = more successes than allowed (e.g. a coupon
   redeemed twice).

## Rules

- **Justify every mutating replay/race** — it sends real (railed) traffic.
- A **strong** IDOR needs the cross response to match YOUR object AND differ from the
  other account's own object. A single replay is a *lead*, not a confirmation — the
  deterministic dual-context sweep (auth_hunt) is what promotes it. Report what you
  observed; don't overclaim.
- Everything is scope-gated + egress-proxied by construction. A `refused` field means
  a gate blocked it (out-of-scope / mutating-without-justification / egress-leak) —
  read it, don't retry blindly.
```

- [ ] **Step 2: Run the full agent suite (no regressions)**

Run: `python3 -m pytest agent/tests`
Expected: all pass (slice-4a 565 + the new send_fn + MCP registration tests).

- [ ] **Step 3: Commit**

```bash
git add skills/idor-replay/SKILL.md
git commit -m "feat(sp3): idor-replay hunt skill — drive the replay MCP tool"
```

---

## Slice-4b Definition of Done

- `python3 -m pytest agent/tests/test_send_fn.py agent/tests/test_replay_mcp_registration.py` — all pass.
- `python3 -m pytest agent/tests` — full agent suite green.
- `replay.build_send_fn`: egress-proxied httpx transport, **fail-closed** on leak/error,
  injected `http_fn`/`ip_fn` seams; `_default_executor` bounded by `REPLAY_MAX_CONCURRENCY`.
- `agent/mcp/replay_mcp_server.py`: `replay` + `replay_race` FastMCP tools, justification-
  railed for mutating/race (refuse before network), scope from env (fail-closed), bounded
  output; registered in `amaterasu-mcp.json`.
- `skills/idor-replay/SKILL.md`: the agent-facing usage doc.
- **Deferred:** a **live egress smoke** (real httpx through the proxy against a benign
  in-scope target, proving the leak guard passes and a real cross-account replay round-trips)
  — run manually like the SP2 live-wiring smoke, not in the unit suite. The **auth_hunt phase
  + `compute_auth_hunt_budget` + feedback edge + §4.9 unauth nav pass** → **slice 4c**.

## Self-Review

- **Spec coverage (§4.6 tool, §5 egress):** leak-guarded egress transport ✓ T1 (fail-closed
  on leak/error, reuses `egress_leak_ok`); `replay`/`replay_race` MCP hands ✓ T2; justification
  rail for mutating/race ✓ T2 (refuse-before-network tested); scope fail-closed from env ✓ T2;
  bounded output ✓ T2; `idor-replay` skill ✓ T3. Concurrency bound (slice-3 carry-forward) ✓ T1.
- **Placeholder scan:** none — full code + commands in every step.
- **Type consistency:** `send_fn` returns `{status,headers,body}` (+`refused`) — the slice-2
  contract consumed by `replay`/`burst`/`cross_burst`; the MCP tools return bounded dicts
  (`_bounded` / race verdict minus `statuses`). `build_send_fn` is the same seam the 4c sweep
  will inject. `justification` is a required positional on `replay_race` (FastMCP marks it
  required) and enforced in-body on both tools.
- **Live-seam honesty:** the httpx transport and MCP stdio are NOT unit-tested (injected
  seams + registration only); the end-to-end live smoke is explicitly deferred, matching how
  SP1/SP2 landed their live seams.
