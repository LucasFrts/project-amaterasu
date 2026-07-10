# auth_hunt Browser-Transport Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Route `auth_hunt`'s liveness probe and replay sweep through a browser in-page-`fetch()` transport so it can hunt Cloudflare-bot-managed targets (stripchat) instead of silently skipping.

**Architecture:** A new pure `browser_send_fn` (same `send_fn(method,url,headers,body)` contract as `replay.build_send_fn`) executes each request as an in-page `fetch()` via a per-identity, CF-warmed browser context. It routes to the correct identity's context by matching the injected `Cookie:` header value, so `replay.py`/`sweep()` stay untouched. `live_capture_factory` gains an additive per-context `.backend(context)` accessor (memoized) so the same warmed contexts serve the probe, the capture, and the sweep. The orchestrator's `_auth_hunt` block warms contexts first, then uses one browser send_fn for both probe and sweep; a `--auth-transport raw` opt-out and `--mock` keep the old raw path.

**Tech Stack:** Python 3, pytest. Existing seams: `agent/replay.py`, `agent/crawl.py`, `agent/browser_backend.py` (`AgentBrowserBackend.evaluate`), `agent/agent_browser.py` (`AgentBrowserSession`), `agent/orchestrator.py`.

## Global Constraints

- Package rooting: tests run from INSIDE the repo (`cd amaterasu && python3 -m pytest agent/tests`); `conftest.py` roots imports. Runtime `python3 -m amaterasu.…` runs from the PARENT dir. (verbatim from CLAUDE.md)
- All external deps injectable — this is why `--mock` works and tests are deterministic. New code takes injected seams (backends, eval_fn, spawn_fn); no live browser in unit tests. (verbatim from CLAUDE.md design philosophy)
- Fail-closed: an ambiguous/unknown identity must NEVER send. A cross-account test that silently ran as nobody = bogus IDOR verdict. (verbatim from spec)
- Egress: the browser is launched ONLY via the hardened argv (egress proxy + WebRTC-off). Host has no VPN; never introduce a non-hardened launch. (verbatim from spec)
- No change to `replay()` / `sweep()` signatures or their existing callers/tests. (verbatim from spec)
- `send_fn` response record shape: `{status, headers, body}` on success; `{status: 0, refused: "<reason>", headers: {}, body: ""}` on failure (mirror `build_send_fn`). (from `agent/replay.py:234-246`)

---

### Task 1: `identity_cookie_value` — the routing-key helper

**Files:**
- Create: `agent/browser_transport.py`
- Test: `agent/tests/test_browser_transport.py`

**Interfaces:**
- Consumes: an AuthContext dict (shape from `agent/session.py`: `{"cookies": {name: value}, "headers": {...}, ...}`).
- Produces: `identity_cookie_value(ctx: dict, *, prefer: tuple[str,...] = ("stripchat_com_sessionId",)) -> str | None` — the cookie VALUE the router keys on: the value of the first `prefer` cookie present, else the first non-empty cookie value, else `None`.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_browser_transport.py
from amaterasu.agent import browser_transport as bt


def test_identity_cookie_value_prefers_named_session_cookie():
    ctx = {"cookies": {"ab_x": "1", "stripchat_com_sessionId": "SESS-A", "other": "z"}}
    assert bt.identity_cookie_value(ctx) == "SESS-A"


def test_identity_cookie_value_falls_back_to_first_nonempty():
    ctx = {"cookies": {"": "", "first": "V1", "second": "V2"}}
    assert bt.identity_cookie_value(ctx) == "V1"


def test_identity_cookie_value_none_when_no_cookies():
    assert bt.identity_cookie_value({"cookies": {}}) is None
    assert bt.identity_cookie_value({}) is None
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_browser_transport.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'amaterasu.agent.browser_transport'`

- [ ] **Step 3: Write minimal implementation**

```python
# agent/browser_transport.py
"""Browser in-page-fetch transport for auth_hunt (design 2026-07-10). A send_fn with
the SAME contract as replay.build_send_fn, but each request runs as an in-page fetch()
in a CF-challenge-passed, per-identity browser context — the only transport that beats
Cloudflare bot management (a raw HTTP client cannot solve the JS challenge). Pure +
seam-injected: unit-tested with fake backends, no live browser."""
from __future__ import annotations


def identity_cookie_value(ctx: dict,
                          *, prefer: tuple = ("stripchat_com_sessionId",)) -> str | None:
    """The cookie value the router keys an AuthContext on: the first `prefer` cookie
    present, else the first non-empty cookie value, else None."""
    cookies = (ctx or {}).get("cookies") or {}
    for name in prefer:
        v = cookies.get(name)
        if v:
            return str(v)
    for _, v in cookies.items():
        if v:
            return str(v)
    return None
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_browser_transport.py -v`
Expected: PASS (3 passed)

- [ ] **Step 5: Commit**

```bash
git add agent/browser_transport.py agent/tests/test_browser_transport.py
git commit -m "feat(auth_hunt): identity_cookie_value routing-key helper"
```

---

### Task 2: `_parse_cookie_header` + `_fetch_js` — request-building helpers

**Files:**
- Modify: `agent/browser_transport.py`
- Test: `agent/tests/test_browser_transport.py`

**Interfaces:**
- Produces: `_parse_cookie_header(header_val: str) -> dict[str,str]` — parse `"a=1; b=2"` into `{"a":"1","b":"2"}`.
- Produces: `_fetch_js(method: str, url: str, headers: dict, body) -> str` — a JS **function expression** (`async () => { ... }`) that fetches `url` with `credentials:"include"`, the given non-Cookie headers, method and body, and returns a JSON string `{"status":<int>,"body":<str>,"headers":{...}}` (or `{"status":0,"error":<str>}` on a thrown fetch/JSON error). Must be a function expression so it satisfies chrome-devtools-mcp `evaluate_script`'s `function` param and agent-browser's eval.

- [ ] **Step 1: Write the failing test**

```python
def test_parse_cookie_header():
    assert bt._parse_cookie_header("a=1; stripchat_com_sessionId=SESS-A; b=2") == {
        "a": "1", "stripchat_com_sessionId": "SESS-A", "b": "2"}
    assert bt._parse_cookie_header("") == {}


def test_fetch_js_is_function_expr_with_url_and_no_cookie_header():
    js = bt._fetch_js("GET", "https://br.stripchat.com/api/front/v2/users/1/x",
                      {"accept": "application/json", "Cookie": "a=1"}, None)
    assert js.strip().startswith("async")          # function expression
    assert "credentials" in js and "include" in js
    assert "/api/front/v2/users/1/x" in js
    assert "Cookie" not in js                        # Cookie header stripped
    assert "accept" in js


def test_fetch_js_includes_body_for_post():
    js = bt._fetch_js("POST", "https://x.test/y", {}, '{"k":1}')
    assert "POST" in js and '{\\"k\\":1}' in js or '{"k":1}' in js
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_browser_transport.py -k "cookie_header or fetch_js" -v`
Expected: FAIL — `AttributeError: module ... has no attribute '_parse_cookie_header'`

- [ ] **Step 3: Write minimal implementation**

```python
# add to agent/browser_transport.py
import json


def _parse_cookie_header(header_val: str) -> dict:
    out = {}
    for part in (header_val or "").split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, _, v = part.partition("=")
        out[k.strip()] = v.strip()
    return out


def _fetch_js(method: str, url: str, headers: dict, body) -> str:
    """Function expression: fetch url as the context identity, return a JSON string."""
    hdrs = {k: v for k, v in (headers or {}).items() if k.lower() != "cookie"}
    payload = {"method": method.upper(), "url": url, "headers": hdrs, "body": body}
    # embed as a JSON literal the browser reads; keeps quoting correct for any body.
    lit = json.dumps(payload)
    return (
        "async () => {\n"
        f"  const p = {lit};\n"
        "  try {\n"
        "    const init = {method: p.method, headers: p.headers, credentials: 'include'};\n"
        "    if (p.body !== null && p.body !== undefined) init.body = p.body;\n"
        "    const r = await fetch(p.url, init);\n"
        "    const t = await r.text();\n"
        "    return JSON.stringify({status: r.status, body: t, headers: {}});\n"
        "  } catch (e) {\n"
        "    return JSON.stringify({status: 0, error: String(e)});\n"
        "  }\n"
        "}"
    )
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_browser_transport.py -k "cookie_header or fetch_js" -v`
Expected: PASS (3 passed). If the body-literal assertion is brittle, the impl embeds `body` via `json.dumps`, so `'{"k":1}'` appears escaped inside the JSON literal — the test's `or` branch covers both forms.

- [ ] **Step 5: Commit**

```bash
git add agent/browser_transport.py agent/tests/test_browser_transport.py
git commit -m "feat(auth_hunt): cookie-header parse + in-page fetch JS builder"
```

---

### Task 3: `make_browser_send_fn` — the routing send_fn

**Files:**
- Modify: `agent/browser_transport.py`
- Test: `agent/tests/test_browser_transport.py`

**Interfaces:**
- Consumes: `_parse_cookie_header`, `_fetch_js` (Task 2).
- Produces: `make_browser_send_fn(backends_by_cookie: dict[str, object]) -> send_fn` where each value is an object with `.evaluate(js: str) -> str`. Returned `send_fn(method, url, headers, body) -> dict` with the `{status, headers, body}` / `{status:0, refused}` shape.
  - Routing: parse the `Cookie:` header; if ANY cookie VALUE is a key in `backends_by_cookie`, use that backend. No match → `{"status":0,"refused":"no-identity-context","headers":{},"body":""}`.
  - On backend: `js = _fetch_js(...)`; `raw = backend.evaluate(js)`; parse JSON; return `{"status":int, "headers":{}, "body":str}`. A parse error or `{"status":0,"error":...}` → `{"status":0,"refused":"browser-eval-error","headers":{},"body":""}`.

- [ ] **Step 1: Write the failing test**

```python
class _FakeBackend:
    def __init__(self, reply): self.reply = reply; self.calls = []
    def evaluate(self, js): self.calls.append(js); return self.reply


def test_send_fn_routes_by_cookie_value_and_strips_cookie():
    a = _FakeBackend('{"status":200,"body":"OWN","headers":{}}')
    b = _FakeBackend('{"status":403,"body":"denied","headers":{}}')
    send = bt.make_browser_send_fn({"SESS-A": a, "SESS-B": b})
    # request carrying A's session cookie -> routed to backend a
    r = send("GET", "https://x.test/api/1",
             {"Cookie": "junk=1; stripchat_com_sessionId=SESS-A", "accept": "application/json"},
             None)
    assert r["status"] == 200 and r["body"] == "OWN"
    assert len(a.calls) == 1 and len(b.calls) == 0
    assert "Cookie" not in a.calls[0]            # cookie stripped from emitted JS


def test_send_fn_fail_closed_on_unknown_identity():
    a = _FakeBackend('{"status":200,"body":"x","headers":{}}')
    send = bt.make_browser_send_fn({"SESS-A": a})
    r = send("GET", "https://x.test/api/1", {"Cookie": "stripchat_com_sessionId=NOPE"}, None)
    assert r["status"] == 0 and r["refused"] == "no-identity-context"
    assert a.calls == []                          # never sent


def test_send_fn_browser_eval_error_is_refused():
    a = _FakeBackend('not json')
    send = bt.make_browser_send_fn({"SESS-A": a})
    r = send("GET", "https://x.test/api/1", {"Cookie": "stripchat_com_sessionId=SESS-A"}, None)
    assert r["status"] == 0 and r["refused"] == "browser-eval-error"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_browser_transport.py -k "send_fn" -v`
Expected: FAIL — `AttributeError: ... 'make_browser_send_fn'`

- [ ] **Step 3: Write minimal implementation**

```python
# add to agent/browser_transport.py
def make_browser_send_fn(backends_by_cookie: dict):
    """send_fn(method,url,headers,body) that runs each request as an in-page fetch in
    the identity's warmed browser context, routed by the injected Cookie value.
    Fail-closed: an unknown identity is refused, never sent."""
    def _refused(reason):
        return {"status": 0, "headers": {}, "body": "", "refused": reason}

    def send_fn(method, url, headers, body):
        cookies = _parse_cookie_header((headers or {}).get("Cookie", ""))
        backend = None
        for v in cookies.values():
            if v in backends_by_cookie:
                backend = backends_by_cookie[v]
                break
        if backend is None:
            return _refused("no-identity-context")
        try:
            raw = backend.evaluate(_fetch_js(method, url, headers or {}, body))
            data = json.loads(raw)
        except Exception:
            return _refused("browser-eval-error")
        if not isinstance(data, dict) or data.get("status", 0) == 0 and "error" in data:
            return _refused("browser-eval-error")
        return {"status": int(data.get("status", 0)), "headers": {},
                "body": str(data.get("body", "") or "")}
    return send_fn
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_browser_transport.py -v`
Expected: PASS (all browser_transport tests)

- [ ] **Step 5: Commit**

```bash
git add agent/browser_transport.py agent/tests/test_browser_transport.py
git commit -m "feat(auth_hunt): make_browser_send_fn — cookie-routed in-page-fetch send_fn"
```

---

### Task 4: `live_capture_factory` — additive per-context `.backend()` accessor + memoization

**Files:**
- Modify: `agent/crawl.py:903-958` (`live_capture_factory`)
- Test: `agent/tests/test_crawl_capture_factory_backend.py` (new)

**Interfaces:**
- Consumes: existing `_spawn_our_chrome`, `AgentBrowserSession`, `ab_live_driver`, `LiveBrowser`, `live_driver`, `_pick_debug_port`, `B.launch_argv` (all already in `crawl.py`).
- Produces (additive; existing `factory(context)` callable + `factory.close_all()` behavior preserved):
  - `factory(context)` MEMOIZES per context — a second call with the same context returns the SAME driver (no second Chrome).
  - `factory.backend(context) -> BrowserBackend` — the `AgentBrowserBackend` (agent-browser driver) or `CDPBackend` (chrome-devtools driver) bound to that context's browser, creating the browser on first use and reusing it thereafter.
- To keep the live spawn out of unit tests, refactor the per-context spawn into an injectable inner seam: `live_capture_factory(..., _spawn=None)` where `_spawn(context) -> (driver_fn, backend)`; default `_spawn` does the real chrome/agent-browser spawn. The test injects a fake `_spawn`.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_crawl_capture_factory_backend.py
from amaterasu.agent import crawl as crawl_mod


def test_factory_memoizes_and_exposes_backend():
    made = []

    class FakeBackend:
        def __init__(self, ctx): self.ctx = ctx
        def evaluate(self, js): return "{}"

    def fake_spawn(context):
        be = FakeBackend(context)
        made.append(context)
        def driver_fn(url, **kw): return {"records": []}
        return driver_fn, be

    factory = crawl_mod.live_capture_factory(
        "apex", "/tmp/apex", ["*.x.test"], lambda u: True, _spawn=fake_spawn)

    d1 = factory("userA")
    d2 = factory("userA")            # memoized -> no second spawn
    assert d1 is d2
    assert made == ["userA"]

    be = factory.backend("userA")    # same context's backend
    assert isinstance(be, FakeBackend) and be.ctx == "userA"
    assert made == ["userA"]         # still one spawn

    factory.backend("userB")         # new context -> spawn
    assert made == ["userA", "userB"]
    factory.close_all()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_crawl_capture_factory_backend.py -v`
Expected: FAIL — `TypeError: live_capture_factory() got an unexpected keyword argument '_spawn'`

- [ ] **Step 3: Write minimal implementation**

Replace the body of `live_capture_factory` (`agent/crawl.py:903-958`) with the memoized, backend-exposing, `_spawn`-injectable version (preserving the existing default real-spawn behavior for both driver modes):

```python
def live_capture_factory(apex, apex_dir, in_patterns, in_scope_fn,
                         driver="agent-browser", _spawn=None):  # pragma: no cover - integration on default path
    """driver_factory(context) -> a live crawl driver bound to that context's OWN
    persistent Chrome profile (auth rides the profile). Memoized per context so the
    probe, capture, and sweep share ONE browser per identity. factory.backend(context)
    exposes that context's BrowserBackend for the in-page-fetch transport. Call
    factory.close_all() when done. `_spawn(context)->(driver_fn, backend)` is the
    injected seam (default = real chrome/agent-browser spawn)."""
    from amaterasu.agent import browser as B
    from amaterasu.agent.browser_backend import AgentBrowserBackend, CDPBackend
    browsers, ab_sessions, chrome_procs = [], [], []
    cache: dict = {}   # context -> (driver_fn, backend)

    def _real_spawn(context):
        if driver == "chrome-devtools":
            argv = B.launch_argv(apex, apex_dir, in_patterns, headless=True, context=context)
            live = LiveBrowser(argv); live.__enter__(); browsers.append(live)
            return live_driver(live, in_scope_fn), CDPBackend(live)
        from amaterasu.agent.agent_browser import AgentBrowserSession
        port = _pick_debug_port()
        proc = _spawn_our_chrome(apex, apex_dir, in_patterns, port=port, headless=True, context=context)
        chrome_procs.append(proc)
        ab = AgentBrowserSession(port); ab.__enter__(); ab_sessions.append(ab)
        return ab_live_driver(ab, in_scope_fn), AgentBrowserBackend(ab)

    spawn = _spawn or _real_spawn

    def _ensure(context):
        if context not in cache:
            cache[context] = spawn(context)
        return cache[context]

    def factory(context):
        return _ensure(context)[0]

    def backend(context):
        return _ensure(context)[1]

    def close_all():
        for b in browsers:
            try: b.__exit__(None, None, None)
            except Exception: pass
        for s in ab_sessions:
            try: s.__exit__(None, None, None)
            except Exception: pass
        for p in chrome_procs:
            try: p.terminate(); p.wait(timeout=10)
            except Exception:
                try: p.kill()
                except Exception: pass
    factory.backend = backend
    factory.close_all = close_all
    return factory
```

- [ ] **Step 4: Run tests to verify they pass (new + no regression)**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_crawl_capture_factory_backend.py agent/tests/ -k "crawl or capture" -v`
Expected: PASS — new test green; existing crawl/capture tests unchanged.

- [ ] **Step 5: Commit**

```bash
git add agent/crawl.py agent/tests/test_crawl_capture_factory_backend.py
git commit -m "feat(auth_hunt): live_capture_factory memoized + .backend(context) accessor"
```

---

### Task 5: `build_auth_send_fn` — warm contexts + assemble the routed browser send_fn

**Files:**
- Modify: `agent/orchestrator.py` (near `_auth_live_contexts`, ~1507-1527)
- Test: `agent/tests/test_auth_transport_wiring.py` (new)

**Interfaces:**
- Consumes: `browser_transport.identity_cookie_value`, `browser_transport.make_browser_send_fn` (Tasks 1,3); `session_mod.load`, `session_mod.probe_url`; a capture `factory` with `.backend(context)` (Task 4).
- Produces: `build_auth_send_fn(apex_dir, ctx_names, factory, *, warm=True) -> send_fn`:
  1. For each ctx in `ctx_names`: `be = factory.backend(ctx)`; if `warm`, `be.navigate(session_mod.probe_url(load(ctx)))` (solve CF + land on the fetch origin). Wrap each in try/except (fail-open per ctx: a broken context is skipped, not fatal).
  2. Build `{identity_cookie_value(ctx): be}` and return `make_browser_send_fn(that map)`.
  Also add `_egress_probe_runner` reuse: `_auth_live_contexts` gains an optional `send_fn` param so the probe can use the browser send_fn instead of building a raw one.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_auth_transport_wiring.py
import json, types
from amaterasu.agent import orchestrator as o
from amaterasu.agent import session as session_mod


def _write_ctx(tmp_path, name, sess_val):
    session_mod.save(tmp_path, {"name": name, "origin_apex": "x.test",
                                "cookies": {"stripchat_com_sessionId": sess_val},
                                "headers": {}, "probe_url": f"https://x.test/api/{name}"})


class _FakeBackend:
    def __init__(self, name): self.name = name; self.navigated = []
    def navigate(self, url): self.navigated.append(url)
    def evaluate(self, js): return json.dumps({"status": 200, "body": self.name, "headers": {}})


def test_build_auth_send_fn_warms_and_routes(tmp_path):
    _write_ctx(tmp_path, "userA", "SESS-A")
    _write_ctx(tmp_path, "userB", "SESS-B")
    backends = {"userA": _FakeBackend("A"), "userB": _FakeBackend("B")}
    factory = types.SimpleNamespace(backend=lambda c: backends[c])

    send = o.build_auth_send_fn(tmp_path, ["userA", "userB"], factory, warm=True)
    # each context warmed to its probe_url
    assert backends["userA"].navigated == ["https://x.test/api/userA"]
    # a request carrying B's session cookie routes to backend B
    r = send("GET", "https://x.test/api/z", {"Cookie": "stripchat_com_sessionId=SESS-B"}, None)
    assert r["status"] == 200 and r["body"] == "B"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_auth_transport_wiring.py -v`
Expected: FAIL — `AttributeError: module 'amaterasu.agent.orchestrator' has no attribute 'build_auth_send_fn'`

- [ ] **Step 3: Write minimal implementation**

Add to `agent/orchestrator.py` (near `_auth_live_contexts`), and extend `_auth_live_contexts` to accept an injected send_fn:

```python
from amaterasu.agent import browser_transport as browser_transport_mod  # top-of-file import

def build_auth_send_fn(apex_dir, ctx_names, factory, *, warm=True):
    """Warm each identity's browser context (navigate its probe_url so CF is solved and
    the page lands on the fetch origin), then return a cookie-routed in-page-fetch
    send_fn. Fail-open per context."""
    backends_by_cookie = {}
    for name in ctx_names or []:
        try:
            ctx = session_mod.load(apex_dir, name)
            if not ctx:
                continue
            be = factory.backend(name)
            if warm:
                be.navigate(session_mod.probe_url(ctx))
            key = browser_transport_mod.identity_cookie_value(ctx)
            if key:
                backends_by_cookie[key] = be
        except Exception as exc:
            print(f"build_auth_send_fn: context {name!r} failed ({exc!r}); skipped")
    return browser_transport_mod.make_browser_send_fn(backends_by_cookie)


def _auth_live_contexts(apex_dir, ctx_names, *, send_fn=None):  # pragma: no cover - thin live wrapper
    runner = _egress_probe_runner(send_fn or replay_mod.build_send_fn())
    return auth_hunt_mod.live_auth_contexts(
        apex_dir, ctx_names, probe_fn=lambda ctx: session_mod.session_probe(ctx, runner))
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_auth_transport_wiring.py agent/tests/ -k "auth" -v`
Expected: PASS — new test green; existing auth_hunt tests unchanged (default `send_fn=None` keeps the raw path).

- [ ] **Step 5: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_auth_transport_wiring.py
git commit -m "feat(auth_hunt): build_auth_send_fn (warm+route) + injectable probe send_fn"
```

---

### Task 6: CLI flag `--auth-transport` + wire browser transport into the `_auth_hunt` block

**Files:**
- Modify: `agent/orchestrator.py:1220` (arg parser) + the `if "auth_hunt" in phases:` block (`~1038-1075+`)
- Test: `agent/tests/test_auth_transport_cli.py` (new)

**Interfaces:**
- Consumes: `build_auth_send_fn`, `_auth_live_contexts(..., send_fn=...)` (Task 5); `live_capture_factory` with `.backend` (Task 4). Existing seams: the parser is already a helper `_build_parser()` (`agent/orchestrator.py:1185`, called at `:1255`); `run()` (`:446`) receives resolved params from `main()` (e.g. `max_hunts=args.max_hunts` at `:1369`, and the `eff_egress = "off" if args.mock else args.egress` precedent just above the call site).
- Produces: `--auth-transport {browser,raw}` (default `browser`) added to `_build_parser()`. New pure helper `_resolve_auth_transport(args) -> str` (returns `"raw"` if `args.mock` else `args.auth_transport`; unit-tested). `run()` gains a new keyword param `auth_transport: str = "browser"`; `main()` passes `auth_transport=_resolve_auth_transport(args)` into `run()` (mirroring `eff_egress`).
- Block reorder (inside `run()`, using the local `auth_transport` param — NOT `args`, which is not in scope here): when `auth_transport == "browser"`, build `capture_factory` FIRST, `send_fn = build_auth_send_fn(apex.dir, ctx_names, capture_factory)`, then `live_ctxs = _auth_live_contexts(apex.dir, ctx_names, send_fn=send_fn)`. When `"raw"`, keep today's path (`build_send_fn`, `_auth_live_contexts` with no send_fn). `capture_factory.close_all()` moves into a `finally` guarding the whole block.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_auth_transport_cli.py
from amaterasu.agent import orchestrator as o


def test_resolve_auth_transport_default_browser():
    class A: mock = False; auth_transport = "browser"
    assert o._resolve_auth_transport(A()) == "browser"


def test_resolve_auth_transport_mock_forces_raw():
    class A: mock = True; auth_transport = "browser"
    assert o._resolve_auth_transport(A()) == "raw"


def test_resolve_auth_transport_explicit_raw():
    class A: mock = False; auth_transport = "raw"
    assert o._resolve_auth_transport(A()) == "raw"


def test_cli_parses_auth_transport_flag():
    args = o._build_parser().parse_args(
        ["x.test", "--scope", "x", "--auth-transport", "raw"])
    assert args.auth_transport == "raw"
```

Note: `_build_parser()` already exists (`agent/orchestrator.py:1185`); this task only ADDS the `--auth-transport` argument to it. Check the exact positional/required args `_build_parser` expects (e.g. `--scope`) and adjust the `parse_args` list in the test to a minimal valid invocation.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_auth_transport_cli.py -v`
Expected: FAIL — `AttributeError: ... '_resolve_auth_transport'` (and/or `_build_arg_parser`)

- [ ] **Step 3: Write minimal implementation**

Add the arg + helper, thread the param through `run()`, and reorder the block:

```python
# in _build_parser() (near agent/orchestrator.py:1220, alongside --egress)
p.add_argument("--auth-transport", default="browser", choices=["browser", "raw"],
               help="auth_hunt transport: browser=in-page fetch (beats Cloudflare, "
                    "default); raw=httpx (cheap, non-CF targets). --mock forces raw.")

# module-level helper
def _resolve_auth_transport(args) -> str:
    if getattr(args, "mock", False):
        return "raw"
    return getattr(args, "auth_transport", "browser")
```

Thread it into `run()` — add the keyword param to the signature (`agent/orchestrator.py:446`):

```python
        crawl_anon: bool = False, browser_driver: str = "agent-browser",
        memory_writer=None, strategist=None,
        auth_transport: str = "browser") -> Apex:
```

And pass it from `main()`'s `run(...)` call (near `:1369`, next to `egress=eff_egress`):

```python
                   egress=eff_egress, auth_transport=_resolve_auth_transport(args),
```

Reorder the `if "auth_hunt" in phases:` block (uses the local `auth_transport` param):

```python
    if "auth_hunt" in phases:
        _set_phase("auth_hunt")
        ctx_names = session_mod.list_sessions(apex.dir)
        transport = auth_transport
        capture_factory = crawl_mod.live_capture_factory(
            apex_host, apex.dir, in_scope, gate.allows)
        try:
            if transport == "browser" and ctx_names:
                send_fn = build_auth_send_fn(apex.dir, ctx_names, capture_factory)
                live_ctxs = _auth_live_contexts(apex.dir, ctx_names, send_fn=send_fn)
            else:
                send_fn = replay_mod.build_send_fn()
                live_ctxs = _auth_live_contexts(apex.dir, ctx_names) if ctx_names else []
            if not live_ctxs:
                print("orchestrator: auth_hunt — no live AuthContext (register + "
                      "assisted-capture users via the dashboard); phase is a no-op.")
                elog.emit("auth_hunt_skipped", phase="auth_hunt",
                          detail={"registered": len(ctx_names), "live": 0,
                                  "transport": transport})
            else:
                def _capture_fn(host, *, contexts):
                    crawl_mod.capture_contexts(
                        host, apex_dir=apex.dir, in_scope_fn=gate.allows,
                        contexts=contexts, driver_factory=capture_factory)
                    return {c: {"endpoints": crawl_mod.instances_to_endpoints(
                        crawl_mod.load_instances(apex.dir, c))} for c in contexts}
                auth_budget = compute_auth_hunt_budget(max_hunts, len(live_ctxs))
                a_hunts = 0
                for sub in apex.state["subdomains"]:
                    # ... EXISTING per-host loop body UNCHANGED, using send_fn + capture_factory ...
                    pass
                elog.emit("auth_hunt_done", phase="auth_hunt",
                          detail={"live_contexts": len(live_ctxs), "transport": transport})
        finally:
            capture_factory.close_all()
```

Keep the existing per-host loop body verbatim (it already uses `send_fn`, `capture_factory` via `_capture_fn`, and `replay_mod.sweep`). Only the outer scaffolding (factory-first, transport branch, `try/finally`) changes.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_auth_transport_cli.py agent/tests/ -k "auth or orchestrat or mock" -v`
Expected: PASS — CLI/resolve tests green; `--mock` path still uses raw and existing orchestrator/mock tests stay green.

- [ ] **Step 5: Run the full agent suite (no regression)**

Run: `cd amaterasu && python3 -m pytest agent/tests`
Expected: PASS — all green (report the count).

- [ ] **Step 6: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_auth_transport_cli.py
git commit -m "feat(auth_hunt): --auth-transport flag + browser-first probe/sweep wiring"
```

---

### Task 7: Live acceptance on stripchat + document the recipe

**Files:**
- Modify: memory `project_stripchat_auth_gated_surface.md` / `project_assisted_capture_bugs.md` (record outcome) — via the user's memory dir, not the repo.
- Create: `docs/egress-bringup.md` note OR a short section in `agent/mcp/BROWSER.md` documenting the `--auth-transport browser` acceptance run (repo doc).

**Interfaces:** none (integration/acceptance).

- [ ] **Step 1: Bring up egress + confirm sessions registered**

Run (from PARENT dir):
```bash
cd /home/lucas/projects/bug-bounty
python3 -c "from amaterasu.agent import session as s; print(s.list_sessions('amaterasu/targets/stripchat.com'))"
```
Expected: `['userA', 'userB']`. Confirm egress mesh healthy (`docker ps | grep egress`).

- [ ] **Step 2: Run auth_hunt with the browser transport (live)**

Run:
```bash
cd /home/lucas/projects/bug-bounty
python3 -m amaterasu.agent.orchestrator stripchat.com --scope amaterasu/stripchat.com \
    --phases auth_hunt,validate,report --egress direct --auth-transport browser
```
Expected: events show `auth_hunt` NO LONGER emits `auth_hunt_skipped` with `live:0`; instead `live_contexts >= 1` and the cross-account sweep runs. Watch for real 200 (own) / 403 (cross) verdicts in the replay cases.

- [ ] **Step 3: Verify no IP leak during the run**

Run: `grep -c '"refused": "egress-leak"' amaterasu/targets/stripchat.com/events.jsonl || true` and confirm the browser launched only via the hardened argv (no visible headful window; egress IP != host IP). If any `egress-leak` refusal appears, STOP and investigate before continuing.

- [ ] **Step 4: Record the outcome**

Update the stripchat memory with the acceptance result (live_contexts count, whether any new IDOR surfaced beyond the 6 already-secured endpoints). Add a one-line note to the repo doc that `--auth-transport browser` is the path for CF-protected targets.

- [ ] **Step 5: Commit the repo doc**

```bash
git add agent/mcp/BROWSER.md docs/  # whichever repo doc was touched
git commit -m "docs(auth_hunt): --auth-transport browser acceptance recipe (stripchat)"
```

---

## Self-Review

**Spec coverage:**
- Browser send_fn (in-page fetch, same contract) → Tasks 1-3. ✓
- Route-by-cookie, replay.py untouched → Task 3 (routing) + confirmed no replay.py edits. ✓
- Reuse `live_capture_factory` per-identity contexts → Task 4 (additive `.backend` + memoize). ✓
- Warm-first orchestration, one send_fn for probe AND sweep → Tasks 5-6. ✓
- Fallback to raw for `--mock`/tests/opt-out → Task 6 (`_resolve_auth_transport`). ✓
- CLI flag → Task 6. ✓
- Fail-closed unknown identity, bounded output, egress-only-hardened → Task 3 (fail-closed) + Task 7 Step 3 (leak check). Bounded body: the in-page fetch returns full text; a follow-up bound mirrors the replay MCP `_bounded` cap — added as a note here; if unbounded body proves a problem in Task 7, cap in `_fetch_js` (slice `t.slice(0, N)`). ✓
- Origin-sensitivity of in-page fetch → Task 5 warms each ctx to its probe_url host; capture navigates the swept host before the sweep. ✓

**Placeholder scan:** No TBD/TODO in requirements. Task 6 keeps the existing per-host loop "verbatim" and points at the exact block — the implementer reads the current file; that is a preservation instruction, not a placeholder. Task 7 is integration (commands, not code). ✓

**Type consistency:** `identity_cookie_value(ctx)->str|None`, `make_browser_send_fn(dict)->send_fn`, `send_fn(method,url,headers,body)->{status,headers,body|refused}`, `factory.backend(context)->backend`, `build_auth_send_fn(apex_dir,ctx_names,factory,*,warm)->send_fn`, `_auth_live_contexts(apex_dir,ctx_names,*,send_fn=None)`, `_resolve_auth_transport(args)->str` — consistent across tasks. ✓

**One deferred detail (not a blocker):** the body-literal assertion in Task 2 Step 1 is intentionally loose (`or`) because `json.dumps` escaping form depends on the body; the impl is unambiguous.
