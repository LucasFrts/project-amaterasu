# SP4 Slice 1 — Co-pilot spine (attach + observe + advisory) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** amaterasu attaches to the operator's leak-verified live Chrome, observes the authenticated traffic + DOM **read-only**, harvests the AuthContext, and surfaces RAG/deterministic probe suggestions in a dashboard Co-pilot tab — **without ever driving the session.**

**Architecture:** A new `BrowserBackend` Protocol (`agent/browser_backend.py`) abstracts the browser so chrome-devtools-mcp is swappable later (Lightpanda/Burp); its `CDPBackend` wraps the existing `crawl.LiveBrowser` + `browser` text-parsers. `agent/copilot.py` holds the deterministic observe loop (`observe_once`: network → SP2 endpoints, scope-tagged; AuthContext harvest via SP1 `capture_session`), the advisory `suggest` (deterministic `classify_endpoint` cards + optional one bounded LLM enrich, fail-open), and the leak-gated launcher + CLI that writes a `copilot.json` snapshot. The `dashboard/` gets a read-only Co-pilot tab reading that snapshot. All live I/O (real Chrome spawn, MCP attach) is behind injected seams / `# pragma: no cover`; the end-to-end attach+observe is a documented deferred live smoke.

**Tech Stack:** Python 3, pytest, FastAPI (dashboard backend), React + Vitest (dashboard frontend). Builds on `agent/browser.py` (`parse_network_rows`, `parse_network_request`, `capture_session`, `save_capture`, `launch_argv`, `attach_argv`, `egress_leak_ok`), `agent/crawl.py` (`LiveBrowser`, `to_endpoint`, `endpoint_key`, `classify_endpoint`), `agent/rank.py` (`rank_surface`), `agent/session.py`, `dashboard/backend/{main,reader}.py`, `dashboard/frontend/`.

## Global Constraints

- **Package rooting:** imports are `amaterasu.agent.*`. Python tests run from INSIDE the repo (`cd amaterasu && python3 -m pytest agent/tests/...`); `conftest.py` roots imports — no `PYTHONPATH`. Frontend tests: `cd dashboard/frontend && npm test`.
- **Read-only in Slice 1 (MANDATORY):** the agent NEVER drives the operator's tab this slice. `CDPBackend` defines `navigate`/`click`/`evaluate` (for Slice 2) but NO Slice-1 code path calls them. `observe_once`/`suggest`/the CLI use only read methods.
- **Egress leak-test gates bring-up (MANDATORY, safety §5.1):** `launch_operator_browser` must REFUSE (raise) unless the browser's exit IP differs from the host IP (reuse `browser.egress_leak_ok`). No leak-verified browser ⇒ no attach. The leak DECISION is unit-tested via an injected `leak_check_fn`; the real IP probe is a live seam.
- **Backend decoupling (MANDATORY, the operator's explicit ask):** ALL co-pilot logic talks to `BrowserBackend`, NEVER to chrome-devtools-mcp / `LiveBrowser` directly. Swapping the backend must not touch `observe_once`/`suggest`/the CLI observe loop. `CDPBackend` is the only impl built now.
- **AuthContext secrecy (safety §5.3):** harvested session persisted via SP1 `browser.save_capture` (gitignored under `targets/<apex>/sessions/`); out-of-scope hosts are never captured (`capture_session` already drops them). Never write cookies/tokens into `copilot.json` or any dashboard payload.
- **Scope-tag, don't scope-filter (safety §5.2):** the observe surface KEEPS out-of-scope endpoints but tags them `in_scope: false`; `suggest` proposes probes ONLY for in-scope items. AuthContext is harvested ONLY from in-scope requests.
- **Determinism in tests:** `observe_once`/`suggest`/the leak gate/the snapshot writer are offline-tested over a `FakeBackend` (canned network rows/details) + injected provider/`query_fn`/`leak_check_fn`/`save_fn`. The real Chrome spawn, `LiveBrowser` attach, and the observe loop are `# pragma: no cover` live seams; the end-to-end attach+observe is a documented deferred live smoke (as SP1/SP2/SP3 landed their live seams).
- **Version pinning:** reuse the existing `CDP_MCP_PIN` in `browser.py`; add no new pin.
- **Spec:** `docs/superpowers/specs/2026-07-08-sp4-copilot-design.md` §7 (Slice 1) + §5 (safety).

---

### Task 1: `BrowserBackend` Protocol + `CDPBackend` (read-only exercised)

**Files:**
- Create: `agent/browser_backend.py`
- Test: `agent/tests/test_browser_backend.py`

**Interfaces:**
- Consumes: `browser.parse_network_rows`, `browser.parse_network_request` (a `LiveBrowser`-like object with `.call(name, args) -> text`).
- Produces:
  - `browser_backend.BrowserBackend` (Protocol): `observe_network(since=None) -> list[dict]`, `get_request(ref) -> dict`, `snapshot_dom() -> str`, `navigate(url) -> None`, `click(uid) -> None`, `evaluate(script) -> str`, `close() -> None`.
  - `browser_backend.CDPBackend(live)` — the chrome-devtools-mcp impl. Read methods parse via the `browser` module; drive methods are thin single tool-calls (defined for Slice 2, NOT called this slice).

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_browser_backend.py`:

```python
from amaterasu.agent.browser_backend import CDPBackend


class _FakeLive:
    """Records (tool, args) and returns canned chrome-devtools-mcp text."""
    def __init__(self, texts):
        self.texts = texts
        self.calls = []

    def call(self, name, args):
        self.calls.append((name, args))
        return self.texts.get(name, "")


_NET_TEXT = ("reqid=1 GET https://h.test/api/orders/8 [200]\n"
             "reqid=2 POST https://h.test/api/pay [201]\n")
_DETAIL_TEXT = ("## Request https://h.test/api/orders/8\n"
                "### Request Headers\n"
                "- Cookie: sid=abc\n"
                "- Authorization: Bearer xyz\n"
                "### Response Body\n{}\n")


def test_observe_network_parses_rows():
    b = CDPBackend(_FakeLive({"list_network_requests": _NET_TEXT}))
    rows = b.observe_network()
    assert [r["reqid"] for r in rows] == [1, 2]
    assert rows[0]["method"] == "GET" and rows[0]["url"] == "https://h.test/api/orders/8"


def test_get_request_returns_url_and_headers():
    b = CDPBackend(_FakeLive({"get_network_request": _DETAIL_TEXT}))
    d = b.get_request(1)
    assert d["url"] == "https://h.test/api/orders/8"
    assert d["headers"]["Cookie"] == "sid=abc" and d["headers"]["Authorization"] == "Bearer xyz"


def test_get_request_passes_reqid_to_tool():
    live = _FakeLive({"get_network_request": _DETAIL_TEXT})
    CDPBackend(live).get_request(7)
    assert live.calls == [("get_network_request", {"reqid": 7})]


def test_snapshot_dom_calls_take_snapshot():
    live = _FakeLive({"take_snapshot": "TREE"})
    assert CDPBackend(live).snapshot_dom() == "TREE"
    assert live.calls == [("take_snapshot", {})]


def test_drive_methods_route_to_right_tools_but_are_slice2():
    live = _FakeLive({})
    b = CDPBackend(live)
    b.navigate("https://h.test/x")
    b.click("uid-9")
    b.evaluate("() => 1")
    assert live.calls == [("navigate_page", {"url": "https://h.test/x"}),
                          ("click", {"uid": "uid-9"}),
                          ("evaluate_script", {"function": "() => 1"})]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_browser_backend.py -v`
Expected: FAIL — `No module named 'amaterasu.agent.browser_backend'`.

- [ ] **Step 3: Implement `agent/browser_backend.py`**

```python
"""The browser abstraction (SP4 §3). ALL co-pilot logic talks to BrowserBackend,
never to chrome-devtools-mcp directly, so the backend is swappable later
(Lightpanda headless / Burp traffic source). Only CDPBackend is built now."""
from __future__ import annotations

from typing import Protocol

from amaterasu.agent import browser as B

_NET_PAGE_SIZE = 200


class BrowserBackend(Protocol):
    # read-only observation (always available)
    def observe_network(self, since=None) -> list[dict]: ...   # [{reqid,method,url,status}]
    def get_request(self, ref) -> dict: ...                    # {url, headers}
    def snapshot_dom(self) -> str: ...                         # a11y/DOM tree text
    # driving (Slice 2 — only while the caller holds the control lock)
    def navigate(self, url: str) -> None: ...
    def click(self, uid: str) -> None: ...
    def evaluate(self, script: str) -> str: ...
    # lifecycle
    def close(self) -> None: ...


class CDPBackend:
    """chrome-devtools-mcp implementation over a LiveBrowser-like `.call(tool,args)`."""

    def __init__(self, live):
        self._live = live

    # ── read-only (exercised in Slice 1) ──────────────────────────────────────
    def observe_network(self, since=None) -> list[dict]:
        txt = self._live.call("list_network_requests", {"pageSize": _NET_PAGE_SIZE})
        return B.parse_network_rows(txt)

    def get_request(self, ref) -> dict:
        return B.parse_network_request(self._live.call("get_network_request", {"reqid": ref}))

    def snapshot_dom(self) -> str:
        return self._live.call("take_snapshot", {})

    # ── driving (defined for Slice 2 — NO Slice-1 caller invokes these) ────────
    def navigate(self, url: str) -> None:
        self._live.call("navigate_page", {"url": url})

    def click(self, uid: str) -> None:
        self._live.call("click", {"uid": uid})

    def evaluate(self, script: str) -> str:
        return self._live.call("evaluate_script", {"function": script})

    def close(self) -> None:
        # LiveBrowser owns its own lifecycle (context manager); nothing to close here.
        return None
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_browser_backend.py -v`
Expected: 5 passed.

- [ ] **Step 5: Commit**

```bash
git add agent/browser_backend.py agent/tests/test_browser_backend.py
git commit -m "feat(sp4): BrowserBackend Protocol + CDPBackend (swap seam; read-only exercised)"
```

---

### Task 2: `observe_once` — scope-tagged surface + AuthContext harvest

**Files:**
- Create: `agent/copilot.py`
- Test: `agent/tests/test_copilot_observe.py`

**Interfaces:**
- Consumes: a `BrowserBackend` (Task 1), `crawl.to_endpoint`, `crawl.endpoint_key`, `browser.capture_session`, `browser.save_capture`.
- Produces:
  - `copilot.observe_once(backend, *, in_scope_fn, origin_apex, apex_dir, session_name="copilot", save_fn=None) -> dict` returning `{"surface": [endpoint+{"in_scope":bool}], "authcontext_saved": name|None}`. Deterministic; no LLM. Dedup by `endpoint_key`. Harvests the AuthContext ONLY from in-scope requests; persists it only if non-empty.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_copilot_observe.py`:

```python
from amaterasu.agent import copilot


class _FakeBackend:
    def __init__(self, rows, details):
        self._rows = rows
        self._details = details       # {reqid: {url, headers}}
        self.detail_calls = []

    def observe_network(self, since=None):
        return self._rows

    def get_request(self, ref):
        self.detail_calls.append(ref)
        return self._details[ref]


def _in_scope(url):
    return "h.test" in url


ROWS = [
    {"reqid": 1, "method": "GET", "url": "https://h.test/api/orders/8", "status": 200},
    {"reqid": 2, "method": "GET", "url": "https://h.test/api/orders/8", "status": 200},  # dup
    {"reqid": 3, "method": "GET", "url": "https://evil.test/x", "status": 200},           # out
]
DETAILS = {
    1: {"url": "https://h.test/api/orders/8", "headers": {"Cookie": "sid=abc"}},
    3: {"url": "https://evil.test/x", "headers": {"Cookie": "leak=1"}},
}


def test_observe_dedups_and_scope_tags():
    saved = {}
    out = copilot.observe_once(
        _FakeBackend(ROWS, DETAILS), in_scope_fn=_in_scope, origin_apex="h.test",
        apex_dir="/t/apex", save_fn=lambda apex_dir, ctx: saved.update(ctx))
    urls = [(s["url"], s["in_scope"]) for s in out["surface"]]
    assert ("https://h.test/api/orders/8", True) in urls
    assert ("https://evil.test/x", False) in urls
    assert len(out["surface"]) == 2                       # reqid 2 deduped by endpoint_key


def test_observe_harvests_authcontext_only_from_in_scope():
    saved = {}
    backend = _FakeBackend(ROWS, DETAILS)
    out = copilot.observe_once(
        backend, in_scope_fn=_in_scope, origin_apex="h.test",
        apex_dir="/t/apex", save_fn=lambda apex_dir, ctx: saved.update(ctx))
    assert 3 not in backend.detail_calls                  # out-of-scope: no detail fetch
    assert saved["cookies"] == {"sid": "abc"}             # only in-scope cookie captured
    assert out["authcontext_saved"] == "copilot"


def test_observe_no_save_when_no_session():
    rows = [{"reqid": 5, "method": "GET", "url": "https://h.test/pub", "status": 200}]
    details = {5: {"url": "https://h.test/pub", "headers": {}}}   # no cookie/auth
    saved = []
    out = copilot.observe_once(
        _FakeBackend(rows, details), in_scope_fn=_in_scope, origin_apex="h.test",
        apex_dir="/t/apex", save_fn=lambda apex_dir, ctx: saved.append(ctx))
    assert out["authcontext_saved"] is None and saved == []
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_copilot_observe.py -v`
Expected: FAIL — `No module named 'amaterasu.agent.copilot'`.

- [ ] **Step 3: Implement `observe_once` in `agent/copilot.py`**

Create `agent/copilot.py` with:

```python
"""SP4 co-pilot spine (Slice 1): attach to the operator's live Chrome (via a
BrowserBackend), observe the authenticated surface READ-ONLY, harvest the
AuthContext, and produce advisory suggestions. The agent NEVER drives the session
this slice. Live paths (Chrome spawn, MCP attach, the observe loop) are seams;
observe/suggest/leak-gate logic is pure + offline-tested."""
from __future__ import annotations

from amaterasu.agent import browser as B
from amaterasu.agent import crawl as crawl_mod


def observe_once(backend, *, in_scope_fn, origin_apex, apex_dir,
                 session_name="copilot", save_fn=None) -> dict:
    """One read-only observation pass over the operator's live session. Returns the
    scope-tagged surface (dedup by endpoint_key, KEEPS out-of-scope tagged) and
    harvests the AuthContext from IN-SCOPE requests only (persisted iff non-empty).
    backend is a BrowserBackend; save_fn defaults to browser.save_capture."""
    rows = backend.observe_network() or []
    seen: set = set()
    surface: list[dict] = []
    detail_reqs: list[dict] = []
    for r in rows:
        ep = crawl_mod.to_endpoint(r)
        if ep is None:
            continue
        key = crawl_mod.endpoint_key(ep)
        if key in seen:
            continue
        seen.add(key)
        ep["in_scope"] = bool(in_scope_fn(ep["url"]))
        surface.append(ep)
        if ep["in_scope"]:
            try:
                detail_reqs.append(backend.get_request(r.get("reqid")))
            except Exception:
                pass          # one bad detail never sinks the observation
    ctx = B.capture_session(detail_reqs, name=session_name, origin_apex=origin_apex)
    saved = None
    if ctx.get("cookies") or ctx.get("headers"):
        (save_fn or B.save_capture)(apex_dir, ctx)
        saved = session_name
    return {"surface": surface, "authcontext_saved": saved}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_copilot_observe.py -v`
Expected: 3 passed.

- [ ] **Step 5: Commit**

```bash
git add agent/copilot.py agent/tests/test_copilot_observe.py
git commit -m "feat(sp4): copilot observe_once — scope-tagged surface + in-scope AuthContext harvest"
```

---

### Task 3: `suggest` — advisory cards (deterministic + optional LLM enrich, fail-open)

**Files:**
- Modify: `agent/copilot.py` (add `suggest`, `_enrich`)
- Test: `agent/tests/test_copilot_suggest.py`

**Interfaces:**
- Consumes: `crawl.classify_endpoint`, `rank.rank_surface`. Injected seams: `provider` (an `LLMProvider`), `query_fn` (RAG).
- Produces:
  - `copilot.suggest(surface, *, provider=None, query_fn=None) -> list[dict]` — ranked advisory cards `{"vuln_class","url","param","impact_tier","rank_boost","why","confidence"}` for IN-SCOPE items whose deterministic class is not `generic`. Optional one bounded LLM enrich sets `why`; ANY enrich error falls back to the deterministic cards (fail-open).

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_copilot_suggest.py`:

```python
from amaterasu.agent import copilot


def _ep(method, path, url, params, in_scope=True):
    return {"method": method, "path": path, "url": url, "params": params,
            "in_scope": in_scope, "status": 200}


def test_suggest_deterministic_cards_for_in_scope_only():
    surface = [
        _ep("POST", "/api/orders/8", "https://h.test/api/orders/8", ["id"]),   # idor-ish, tier1
        _ep("GET", "/style.css", "https://h.test/style.css", []),              # static -> generic, dropped
        _ep("POST", "/api/pay", "https://evil.test/api/pay", ["amount"], in_scope=False),  # out, dropped
    ]
    cards = copilot.suggest(surface)
    assert cards and all(c["vuln_class"] != "generic" for c in cards)
    assert all("evil.test" not in c["url"] for c in cards)       # out-of-scope excluded
    assert cards[0]["impact_tier"] == 1                          # ranked impact-first


def test_suggest_llm_enrich_failopen_keeps_deterministic():
    surface = [_ep("POST", "/api/orders/8", "https://h.test/api/orders/8", ["id"])]

    class _BoomProvider:
        def complete(self, *a, **k):
            raise RuntimeError("llm down")

    cards = copilot.suggest(surface, provider=_BoomProvider(), query_fn=lambda *a, **k: [])
    assert len(cards) == 1 and cards[0]["vuln_class"] != "generic"  # survived enrich failure


def test_suggest_empty_surface_is_empty():
    assert copilot.suggest([]) == []
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_copilot_suggest.py -v`
Expected: FAIL — `module 'copilot' has no attribute 'suggest'`.

- [ ] **Step 3: Implement `suggest` + `_enrich` in `agent/copilot.py`**

Add the import at the top of `agent/copilot.py` (extend existing imports):

```python
from amaterasu.agent import rank as rank_mod
```

Append:

```python
def suggest(surface, *, provider=None, query_fn=None) -> list[dict]:
    """Advisory probe cards for the operator (SP4 §7.1). Deterministic base:
    classify_endpoint over each IN-SCOPE endpoint (generic dropped), impact-ranked.
    Optional ONE bounded LLM enrich annotates `why`; any error falls back to the
    deterministic cards (fail-open — a missing suggestion is never fatal)."""
    cards: list[dict] = []
    for ep in surface or []:
        if not ep.get("in_scope"):
            continue
        cls = crawl_mod.classify_endpoint(ep)
        if cls.get("vuln_class") == "generic":
            continue
        params = ep.get("params") or []
        cards.append({"vuln_class": cls["vuln_class"], "url": ep.get("url", ""),
                      "param": params[0] if params else "",
                      "impact_tier": cls["impact_tier"], "rank_boost": cls["rank_boost"],
                      "why": "", "confidence": "lead"})
    cards = rank_mod.rank_surface(cards)
    if provider is not None and cards:
        try:
            cards = _enrich(cards, provider=provider, query_fn=query_fn)
        except Exception:
            pass       # fail-open: keep the deterministic cards
    return cards


def _enrich(cards, *, provider, query_fn):
    """One bounded LLM pass that fills each card's `why` from RAG intel. Best-effort;
    the caller wraps this in try/except (fail-open). Kept small + injected for tests."""
    from amaterasu.agent import analyst as analyst_mod
    classes = sorted({c["vuln_class"] for c in cards})
    intel = analyst_mod.analyze(" ".join(classes), query_fn=query_fn) if query_fn else []
    hint = "; ".join(str(i.get("title", ""))[:80] for i in intel[:3])
    for c in cards:
        c["why"] = hint or c["vuln_class"]
    return cards
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_copilot_suggest.py -v`
Expected: 3 passed.

- [ ] **Step 5: Commit**

```bash
git add agent/copilot.py agent/tests/test_copilot_suggest.py
git commit -m "feat(sp4): copilot suggest — deterministic classify cards + fail-open LLM enrich"
```

---

### Task 4: leak-gated launcher + snapshot writer + CLI

**Files:**
- Modify: `agent/copilot.py` (add `launch_operator_browser`, `write_copilot_snapshot`, `_default_spawn`, `run`, `main`)
- Test: `agent/tests/test_copilot_launch.py`

**Interfaces:**
- Consumes: `browser.launch_argv` (headful + `remote_debug_port`), `browser.attach_argv`, `browser.egress_leak_ok`, `crawl.LiveBrowser`. Injected seams: `spawn_fn`, `leak_check_fn`, `now_fn`.
- Produces:
  - `copilot.launch_operator_browser(apex, apex_dir, in_patterns, *, port=9223, spawn_fn=None, leak_check_fn) -> int` — spawns the operator's HEADFUL Chrome then GATES on the leak-test; RAISES `RuntimeError` on leak; returns `port` on pass.
  - `copilot.write_copilot_snapshot(apex_dir, surface, cards, *, now_fn=None) -> Path` — writes `targets/<apex>/copilot.json` `{surface, cards, ts}` (NEVER any cookie/token).
  - `copilot.run(...)` / `copilot.main(argv)` — the live loop (attach → observe → suggest → snapshot); `# pragma: no cover`.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_copilot_launch.py`:

```python
import json
from pathlib import Path

from amaterasu.agent import copilot


def test_launch_refuses_on_egress_leak():
    spawned = {}
    try:
        copilot.launch_operator_browser(
            "h.test", "/t/apex", ["h.test"], port=9301,
            spawn_fn=lambda *a, **k: spawned.setdefault("did", True),
            leak_check_fn=lambda: False)          # leak -> refuse
        assert False, "expected RuntimeError on leak"
    except RuntimeError as exc:
        assert "leak" in str(exc).lower()
    assert spawned.get("did")                     # browser was spawned before the gate ran


def test_launch_returns_port_when_clean():
    port = copilot.launch_operator_browser(
        "h.test", "/t/apex", ["h.test"], port=9302,
        spawn_fn=lambda *a, **k: None, leak_check_fn=lambda: True)
    assert port == 9302


def test_snapshot_writes_surface_and_cards_no_secrets(tmp_path):
    surface = [{"url": "https://h.test/api/orders/8", "in_scope": True,
                "method": "GET", "params": ["id"]}]
    cards = [{"vuln_class": "idor", "url": "https://h.test/api/orders/8",
              "param": "id", "impact_tier": 1, "why": "x", "confidence": "lead"}]
    p = copilot.write_copilot_snapshot(str(tmp_path), surface, cards,
                                       now_fn=lambda: "2026-07-08T00:00:00Z")
    data = json.loads(Path(p).read_text())
    assert data["surface"] == surface and data["cards"] == cards
    assert data["ts"] == "2026-07-08T00:00:00Z"
    assert "cookie" not in Path(p).read_text().lower()   # never leaks a session
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_copilot_launch.py -v`
Expected: FAIL — `module 'copilot' has no attribute 'launch_operator_browser'`.

- [ ] **Step 3: Implement in `agent/copilot.py`**

Add to the imports at the top:

```python
import json
from pathlib import Path
```

Append:

```python
def launch_operator_browser(apex, apex_dir, in_patterns, *, port=9223,
                            spawn_fn=None, leak_check_fn) -> int:
    """Spawn the operator's HEADFUL Chrome (egress proxy + remote-debug `port`) and
    GATE on the egress leak-test (safety §5.1). RAISES RuntimeError if the browser
    egresses the host IP — no leak-verified browser, no attach. spawn_fn is the live
    seam (real Chrome launch); leak_check_fn()->bool is injected (real = browser exit
    IP != host IP via egress_leak_ok)."""
    (spawn_fn or _default_spawn)(apex, apex_dir, in_patterns, port)
    if not leak_check_fn():
        raise RuntimeError(
            "copilot: operator browser egress LEAK — refusing to attach. The browser "
            "must exit through the proxy, not the host IP. Check the egress mesh "
            "(arsenal/docker/egress-up.sh) and BROWSER_PROXY.")
    return port


def _default_spawn(apex, apex_dir, in_patterns, port):  # pragma: no cover - integration
    """Real headful Chrome spawn for the operator (egress-proxied, remote-debug on
    `port`). The operator logs in / passes bot-check by hand in this window."""
    import subprocess
    argv = B.launch_argv(apex, apex_dir, in_patterns, headless=False,
                         remote_debug_port=port)
    subprocess.Popen(argv)


def write_copilot_snapshot(apex_dir, surface, cards, *, now_fn=None) -> Path:
    """Persist the dashboard-facing co-pilot snapshot (surface + advisory cards). NEVER
    includes cookies/tokens — the AuthContext is stored separately + gitignored."""
    ts = (now_fn or _now)()
    p = Path(apex_dir) / "copilot.json"
    p.write_text(json.dumps({"surface": surface, "cards": cards, "ts": ts}, indent=2),
                 encoding="utf-8")
    return p


def _now() -> str:  # pragma: no cover - trivial wall-clock
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run(apex, apex_dir, in_patterns, *, in_scope_fn, origin_apex, provider=None,
        query_fn=None, port=9223, iterations=None):  # pragma: no cover - integration
    """The live co-pilot loop: attach to the operator's Chrome, then repeatedly
    observe (read-only) → suggest → write the snapshot. Read-only this slice."""
    from amaterasu.agent.browser_backend import CDPBackend
    argv = B.attach_argv(port)
    with crawl_mod.LiveBrowser(argv) as live:
        backend = CDPBackend(live)
        i = 0
        while iterations is None or i < iterations:
            obs = observe_once(backend, in_scope_fn=in_scope_fn,
                               origin_apex=origin_apex, apex_dir=apex_dir)
            cards = suggest(obs["surface"], provider=provider, query_fn=query_fn)
            write_copilot_snapshot(apex_dir, obs["surface"], cards)
            i += 1


def main(argv=None):  # pragma: no cover - CLI wiring
    import argparse
    from amaterasu.agent.config import TARGETS_DIR
    from amaterasu.agent.scope_gate import ScopeGate
    from amaterasu.agent.orchestrator import _read_scope, _read_out_scope, resolve_apex_dir
    ap = argparse.ArgumentParser(prog="python3 -m amaterasu.agent.copilot")
    ap.add_argument("apex")
    ap.add_argument("--scope", required=True)
    ap.add_argument("--port", type=int, default=9223)
    args = ap.parse_args(argv)
    apex_dir = Path(TARGETS_DIR) / resolve_apex_dir(args.apex)
    in_scope = _read_scope(args.scope)
    gate = ScopeGate(in_scope, _read_out_scope(args.scope))
    # Live bring-up: leak-gated spawn, then attach + loop. The operator logs in here.
    from amaterasu.agent import browser as _B
    def _leak_check():
        return _B.egress_leak_ok(_B._browser_exit_ip(args.port), _B._host_ip())
    launch_operator_browser(args.apex, apex_dir, in_scope, port=args.port,
                            leak_check_fn=_leak_check)
    run(args.apex, apex_dir, in_scope, in_scope_fn=gate.allows,
        origin_apex=args.apex, port=args.port)


if __name__ == "__main__":  # pragma: no cover
    main()
```

> Implementer note: `main()` references `browser._browser_exit_ip(port)` — the "read the attached browser's exit IP through the proxy" helper. If it does not already exist in `browser.py` (SP1 slice-3 added the browser leak-test; check for the exact name — it may be `_browser_ip` / part of `doctor`), reuse the existing SP1 leak-probe rather than adding a new one; adapt the `_leak_check` closure to the real helper. `main()` is `# pragma: no cover`, so this wiring is validated by the deferred live smoke, not the unit suite — but use the REAL existing name.

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_copilot_launch.py -v`
Expected: 3 passed.

- [ ] **Step 5: Run the full agent suite (no regressions)**

Run: `python3 -m pytest agent/tests`
Expected: all pass (the new co-pilot modules are additive; nothing else changes).

- [ ] **Step 6: Commit**

```bash
git add agent/copilot.py agent/tests/test_copilot_launch.py
git commit -m "feat(sp4): copilot leak-gated launcher + snapshot writer + CLI (live loop seam)"
```

---

### Task 5: dashboard Co-pilot tab (read-only)

**Files:**
- Modify: `dashboard/backend/reader.py` (add `parse_copilot`)
- Modify: `dashboard/backend/main.py` (add `GET /api/targets/{apex}/copilot`)
- Create: `dashboard/frontend/src/copilotView.js` (pure formatter) + `dashboard/frontend/src/copilotView.test.js`
- Create: `dashboard/frontend/src/components/Copilot.jsx`
- Modify: `dashboard/frontend/src/api.js` (add `fetchCopilot`), `dashboard/frontend/src/components/Tabs.jsx` (+ wherever tabs are wired, mirror the Consults/Credentials tab)
- Test: `dashboard/backend` test for the route (mirror the consults route test)

**Interfaces:**
- Consumes: `copilot.write_copilot_snapshot`'s `targets/<apex>/copilot.json`.
- Produces:
  - `reader.parse_copilot(targets_dir, apex) -> dict` — the parsed snapshot, or `{"surface": [], "cards": []}` when absent.
  - `GET /api/targets/{apex}/copilot` — returns that dict.
  - `copilotView.summarize(snapshot) -> {inScopeCount, outScopeCount, cards}` — pure view helper.
  - `Copilot.jsx` — renders the live surface table + suggestion cards (read-only).

- [ ] **Step 1: Write the failing backend test**

Add to the existing dashboard backend tests (mirror the consults route test; find it with `grep -rn "consults" dashboard/backend`). Create `dashboard/backend/test_copilot_route.py` (or add to the existing test module):

```python
import json
from pathlib import Path
from dashboard.backend import reader


def test_parse_copilot_absent_is_empty(tmp_path):
    assert reader.parse_copilot(tmp_path, "h.test") == {"surface": [], "cards": []}


def test_parse_copilot_reads_snapshot(tmp_path):
    apex_dir = tmp_path / "h.test"
    apex_dir.mkdir()
    (apex_dir / "copilot.json").write_text(json.dumps(
        {"surface": [{"url": "https://h.test/x", "in_scope": True}],
         "cards": [{"vuln_class": "idor", "url": "https://h.test/x"}], "ts": "T"}))
    out = reader.parse_copilot(tmp_path, "h.test")
    assert out["cards"][0]["vuln_class"] == "idor"
    assert out["surface"][0]["in_scope"] is True
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest dashboard/backend/test_copilot_route.py -v`
Expected: FAIL — `module 'reader' has no attribute 'parse_copilot'`.

- [ ] **Step 3: Implement `parse_copilot` + the route**

In `dashboard/backend/reader.py` (mirror the existing `parse_consults` shape — check its exact style first):

```python
def parse_copilot(targets_dir, apex: str) -> dict:
    """The SP4 co-pilot snapshot (surface + advisory cards). Empty dict shape when
    the co-pilot hasn't written one yet."""
    import json
    from pathlib import Path
    p = Path(targets_dir) / apex / "copilot.json"
    if not p.exists():
        return {"surface": [], "cards": []}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {"surface": [], "cards": []}
```

In `dashboard/backend/main.py`, after the `get_consults` route:

```python
    @app.get("/api/targets/{apex}/copilot")
    def get_copilot(apex: str):
        return reader.parse_copilot(targets_dir, apex)
```

- [ ] **Step 4: Run the backend test**

Run: `python3 -m pytest dashboard/backend/test_copilot_route.py -v`
Expected: 2 passed.

- [ ] **Step 5: Write the frontend pure-helper test**

Create `dashboard/frontend/src/copilotView.test.js` (mirror `consultDiff.test.js`):

```javascript
import { describe, it, expect } from "vitest";
import { summarize } from "./copilotView";

describe("summarize", () => {
  it("counts in/out of scope and passes cards through", () => {
    const snap = {
      surface: [
        { url: "https://h/x", in_scope: true },
        { url: "https://evil/y", in_scope: false },
      ],
      cards: [{ vuln_class: "idor", url: "https://h/x" }],
    };
    const v = summarize(snap);
    expect(v.inScopeCount).toBe(1);
    expect(v.outScopeCount).toBe(1);
    expect(v.cards).toHaveLength(1);
  });

  it("tolerates an empty snapshot", () => {
    expect(summarize({})).toEqual({ inScopeCount: 0, outScopeCount: 0, cards: [] });
  });
});
```

- [ ] **Step 6: Implement `copilotView.js`**

Create `dashboard/frontend/src/copilotView.js`:

```javascript
export function summarize(snapshot) {
  const surface = (snapshot && snapshot.surface) || [];
  const cards = (snapshot && snapshot.cards) || [];
  return {
    inScopeCount: surface.filter((s) => s.in_scope).length,
    outScopeCount: surface.filter((s) => !s.in_scope).length,
    cards,
  };
}
```

- [ ] **Step 7: Implement the `Copilot.jsx` tab + wire it in**

Create `dashboard/frontend/src/components/Copilot.jsx` (mirror `Consults.jsx` / `Findings.jsx` structure — read the existing one for the fetch + render idiom):

```jsx
import { useEffect, useState } from "react";
import { fetchCopilot } from "../api";
import { summarize } from "../copilotView";

export default function Copilot({ apex }) {
  const [snap, setSnap] = useState({ surface: [], cards: [] });
  useEffect(() => {
    if (!apex) return;
    fetchCopilot(apex).then(setSnap).catch(() => {});
  }, [apex]);
  const v = summarize(snap);
  return (
    <div className="copilot">
      <p>{v.inScopeCount} in-scope · {v.outScopeCount} out-of-scope endpoints observed</p>
      <h4>Suggestions</h4>
      <ul>
        {v.cards.map((c, i) => (
          <li key={i}>
            <b>{c.vuln_class}</b> — {c.url} {c.param ? `(${c.param})` : ""} — {c.why}
          </li>
        ))}
      </ul>
    </div>
  );
}
```

In `dashboard/frontend/src/api.js`, add (mirror the existing `fetch*` helpers):

```javascript
export async function fetchCopilot(apex) {
  const r = await fetch(`${API}/api/targets/${apex}/copilot`);
  return r.json();
}
```

Wire the tab where the other tabs (Consults/Credentials) are registered (`Tabs.jsx` / the screen that lists them — read that file and add a "Co-pilot" entry rendering `<Copilot apex={apex} />`, matching the existing pattern exactly).

- [ ] **Step 8: Run the frontend tests + build**

Run: `cd dashboard/frontend && npm test`
Expected: `copilotView` tests pass + the existing suite stays green.
Run: `npm run build`
Expected: builds clean.

- [ ] **Step 9: Commit**

```bash
git add dashboard/backend/reader.py dashboard/backend/main.py dashboard/backend/test_copilot_route.py \
        dashboard/frontend/src/copilotView.js dashboard/frontend/src/copilotView.test.js \
        dashboard/frontend/src/components/Copilot.jsx dashboard/frontend/src/api.js \
        dashboard/frontend/src/components/Tabs.jsx
git commit -m "feat(sp4): dashboard Co-pilot tab — live surface + advisory cards (read-only)"
```

---

## Slice 1 Definition of Done

- `python3 -m pytest agent/tests` — full agent suite green (new: browser_backend, copilot observe/suggest/launch).
- `cd dashboard/frontend && npm test` — frontend green incl. `copilotView`.
- `browser_backend.CDPBackend` conforms to `BrowserBackend` (read paths tested); ALL co-pilot logic goes through the Protocol, never chrome-devtools-mcp directly.
- `copilot.observe_once` — scope-tagged surface (dedup by `endpoint_key`, out-of-scope kept-and-tagged), AuthContext harvested from in-scope only (gitignored, never in `copilot.json`).
- `copilot.suggest` — impact-ranked deterministic cards + fail-open LLM enrich.
- `copilot.launch_operator_browser` — REFUSES on egress leak (unit-tested via `leak_check_fn`).
- Dashboard "Co-pilot" tab renders the live surface + suggestion cards read-only.
- **Deferred (documented live smoke, not unit-tested — as SP1/SP2/SP3):** the real end-to-end — `browser up --copilot <apex>` spawns a leak-verified headful Chrome, operator logs in, `CDPBackend` attaches, `observe_once` harvests the live authenticated surface + AuthContext, `suggest` posts cards, the dashboard tab shows them.
- **Not in this slice (Slice 2+):** agent driving the tab, the control lock / hand-off UI, the Burp channel, the Lightpanda backend, `current_url()` on the backend (no Slice-1 consumer).

## Self-Review

- **Spec coverage (§7 Slice 1):** launcher leak-gated ✓ T4; `BrowserBackend`+`CDPBackend` ✓ T1; observe loop (endpoints + AuthContext + scope-tag) ✓ T2; advisory engine ✓ T3; dashboard surface ✓ T5; CLI ✓ T4. Safety §5.1 leak-gate ✓ T4; §5.2 scope-tag-not-filter ✓ T2/T3; §5.3 secrecy ✓ T2 (in-scope-only capture) + T4 (no secrets in snapshot). Decoupling ✓ T1 (Protocol) + the "never touch chrome-devtools-mcp directly" constraint.
- **Placeholder scan:** none — complete code in every step. One implementer-note (T4 `_browser_exit_ip` real name) is a "use the existing symbol" reconciliation on a `# pragma: no cover` CLI line, not deferred logic.
- **Type consistency:** surface items are dicts carrying `url`/`method`/`params`/`in_scope` (from `to_endpoint` + the `in_scope` tag); `suggest` cards carry `vuln_class`/`url`/`param`/`impact_tier`/`rank_boost`/`why`/`confidence` and are ranked by `rank_surface` (which keys on `impact_tier`/`rank_boost` — present on every card). `observe_once`'s return `{"surface","authcontext_saved"}` feeds `write_copilot_snapshot(apex_dir, surface, cards)` and the `run` loop. `BrowserBackend.get_request(ref)` returns `{url,headers}` — exactly what `capture_session` consumes. `parse_copilot` returns `{"surface","cards"}` — exactly what `summarize` reads.
