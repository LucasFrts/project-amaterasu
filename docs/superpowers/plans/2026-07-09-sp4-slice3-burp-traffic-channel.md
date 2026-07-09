# SP4 Slice 3 — Burp redundant traffic channel (read-only history merge) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give the co-pilot a second, redundant traffic source — Burp's proxy history — behind the same abstraction as chrome-devtools, so the observed authenticated surface is the union of both (a bot-blocked / not-yet-attached CDP view is backfilled by Burp and vice-versa), deduped by endpoint.

**Architecture:** Split a `TrafficSource` sub-protocol (`observe_network` + `get_request`) out of `BrowserBackend` — `CDPBackend` and `AgentBrowserBackend` already satisfy it; a new `BurpBackend` implements it as a **thin adapter over injected `history_fn`/`detail_fn` seams**. The Burp MCP integration here is LLM-driven with no deterministic Python client, and the Burp MCP Server's history output format is not known in this repo, so the real Burp-MCP SSE call + format-normalization is a **deferred live-wiring seam** (NOT a speculative parser) — exactly how SP1/SP2/SP3/SP4-s1 landed their live seams. `copilot.observe_once` gains an `extra_sources` list and merges every source's traffic, deduped by the SP2 `endpoint_key`. Co-pilot Burp readiness reuses the existing `preflight.burp_ready`.

**Tech Stack:** Python 3, pytest. Builds on `agent/browser_backend.py` (`BrowserBackend`/`CDPBackend`/`AgentBrowserBackend`), `agent/copilot.py` (`observe_once`), `agent/crawl.py` (`to_endpoint`, `endpoint_key`), `agent/browser.py` (`capture_session`, `save_capture`), `agent/preflight.py` (`burp_ready`).

## Global Constraints

- **Package rooting:** imports `amaterasu.agent.*`. Tests from INSIDE the repo (`cd amaterasu && python3 -m pytest agent/tests/...`); `conftest.py` roots imports — no `PYTHONPATH`.
- **No speculative Burp parser (MANDATORY):** `BurpBackend` takes injected `history_fn`/`detail_fn` that ALREADY return the normalized shapes (`[{reqid,method,url,status}]` / `{url,headers}`). The real Burp-MCP SSE connection + format mapping is a `# pragma: no cover` live seam finalized in a deferred smoke — do NOT invent a `parse_burp_*` against an unknown format.
- **Read-only source (MANDATORY):** `BurpBackend` implements ONLY `TrafficSource` (`observe_network`/`get_request`). It does NOT drive (no navigate/click/evaluate) — Burp is a traffic *source*, not a driver. Interception (modifying requests) is explicitly OUT of scope (a later slice).
- **Merge is additive + scope-safe:** `observe_once` merges extra sources into the SAME scope-tag + endpoint_key-dedup + in-scope-only AuthContext-harvest logic already in Slice 1. Out-of-scope endpoints from Burp are kept-and-tagged (never dropped); AuthContext is harvested ONLY from in-scope requests of ANY source; per-source detail is fetched from the SAME source that produced the row (reqid namespaces differ across sources).
- **Secrecy unchanged:** harvested AuthContext persists gitignored via SP1 `save_capture`; never written to `copilot.json`.
- **Determinism in tests:** `BurpBackend` (injected fns), `observe_once` merge (fake CDP + fake Burp source), and the Burp-readiness decision (injected `ready_fn`) are offline-tested. The live Burp-MCP SSE `history_fn`/`detail_fn` is `# pragma: no cover`; the end-to-end (real Burp history merged into the co-pilot surface) is a documented deferred live smoke.
- **Preflight already resolved (not slice-3 work):** `agent/preflight.py` already accepts `BURP_MCP_PROXY_JAR` + legacy `BURP_MCP_JAR` and distinguishes `no_jar` from `unreachable`. Reuse `preflight.burp_ready`; do NOT rewrite it.
- **Spec:** `docs/superpowers/specs/2026-07-08-sp4-copilot-design.md` §4 (ingestion), §3 (`BrowserBackend`/`TrafficSource`), §6 Slice 3.

---

### Task 1: `TrafficSource` protocol + `BurpBackend` adapter

**Files:**
- Modify: `agent/browser_backend.py` (add `TrafficSource` Protocol + `BurpBackend`)
- Test: `agent/tests/test_burp_backend.py`

**Interfaces:**
- Produces:
  - `browser_backend.TrafficSource` (Protocol): `observe_network(since=None) -> list[dict]`, `get_request(ref) -> dict`. (`CDPBackend`/`AgentBrowserBackend` already satisfy it — structural typing, no code change to them.)
  - `browser_backend.BurpBackend(history_fn, detail_fn)` — a read-only `TrafficSource` over Burp's proxy history. `observe_network` returns `list(history_fn() or [])`; `get_request(ref)` returns `detail_fn(ref) or {"url":"","headers":{}}`. No driving methods.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_burp_backend.py`:

```python
from amaterasu.agent.browser_backend import BurpBackend


def test_observe_network_delegates_to_history_fn():
    rows = [{"reqid": 1, "method": "GET", "url": "https://h.test/a", "status": 200}]
    b = BurpBackend(history_fn=lambda: rows, detail_fn=lambda ref: {})
    assert b.observe_network() == rows


def test_observe_network_none_is_empty():
    b = BurpBackend(history_fn=lambda: None, detail_fn=lambda ref: {})
    assert b.observe_network() == []


def test_get_request_delegates_to_detail_fn():
    b = BurpBackend(history_fn=lambda: [],
                    detail_fn=lambda ref: {"url": "https://h.test/a", "headers": {"Cookie": "x=1"}})
    d = b.get_request(1)
    assert d["url"] == "https://h.test/a" and d["headers"]["Cookie"] == "x=1"


def test_get_request_none_is_empty_shape():
    b = BurpBackend(history_fn=lambda: [], detail_fn=lambda ref: None)
    assert b.get_request(9) == {"url": "", "headers": {}}


def test_burp_backend_has_no_driving_methods():
    # Burp is a traffic SOURCE, not a driver — it must not expose navigate/click/evaluate.
    b = BurpBackend(history_fn=lambda: [], detail_fn=lambda ref: {})
    assert not hasattr(b, "navigate") and not hasattr(b, "click") and not hasattr(b, "evaluate")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_burp_backend.py -v`
Expected: FAIL — `cannot import name 'BurpBackend'`.

- [ ] **Step 3: Implement in `agent/browser_backend.py`**

After the `BrowserBackend` Protocol (before `CDPBackend`), add the sub-protocol:

```python
class TrafficSource(Protocol):
    """The read-only traffic half of a backend (SP4 §4). CDPBackend and
    AgentBrowserBackend already satisfy it; BurpBackend implements ONLY this (Burp is
    a traffic source, not a driver). Lets the co-pilot merge several sources."""
    def observe_network(self, since=None) -> list[dict]: ...   # [{reqid,method,url,status}]
    def get_request(self, ref) -> dict: ...                    # {url, headers}
```

At the end of the file, add:

```python
class BurpBackend:
    """A read-only TrafficSource over Burp's proxy history (SP4 §4 redundant channel).
    Thin adapter over injected seams — history_fn() -> [{reqid,method,url,status}] and
    detail_fn(reqid) -> {url,headers} — that ALREADY return the normalized shapes. The
    real Burp-MCP SSE calls + Burp-history format normalization are the deferred
    live-wiring seam (the Burp MCP Server output format is not known here), NOT a
    speculative parser. No driving methods: Burp is a source, never a driver."""

    def __init__(self, history_fn, detail_fn):
        self._history_fn = history_fn
        self._detail_fn = detail_fn

    def observe_network(self, since=None) -> list[dict]:
        return list(self._history_fn() or [])

    def get_request(self, ref) -> dict:
        return self._detail_fn(ref) or {"url": "", "headers": {}}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_burp_backend.py -v`
Expected: 5 passed.

- [ ] **Step 5: Commit**

```bash
git add agent/browser_backend.py agent/tests/test_burp_backend.py
git commit -m "feat(sp4): TrafficSource protocol + BurpBackend (read-only history adapter, injected seam)"
```

---

### Task 2: `observe_once` merges extra traffic sources

**Files:**
- Modify: `agent/copilot.py` (`observe_once` gains `extra_sources`)
- Test: `agent/tests/test_copilot_observe_merge.py`

**Interfaces:**
- Consumes: a primary `backend` + a list of `TrafficSource` (`extra_sources`), `crawl.to_endpoint`, `crawl.endpoint_key`, `browser.capture_session`, `browser.save_capture`.
- Produces:
  - `copilot.observe_once(backend, *, in_scope_fn, origin_apex, apex_dir, session_name="copilot", save_fn=None, extra_sources=None) -> dict` — same return `{"surface","authcontext_saved"}`, now merging the primary backend + every `extra_sources` source. Cross-source dedup by `endpoint_key`; each source's detail is fetched from THAT source; AuthContext harvested from the in-scope details of ANY source.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_copilot_observe_merge.py`:

```python
from amaterasu.agent import copilot


class _Source:
    def __init__(self, rows, details):
        self._rows, self._details = rows, details
        self.detail_calls = []
    def observe_network(self, since=None):
        return self._rows
    def get_request(self, ref):
        self.detail_calls.append(ref)
        return self._details[ref]


def _in_scope(url):
    return "h.test" in url


# CDP sees endpoint A (in-scope). Burp sees A (dup) + B (in-scope, Burp-only) + evil (out).
CDP_ROWS = [{"reqid": 1, "method": "GET", "url": "https://h.test/api/a", "status": 200}]
CDP_DET = {1: {"url": "https://h.test/api/a", "headers": {"Cookie": "sid=cdp"}}}
BURP_ROWS = [
    {"reqid": 10, "method": "GET", "url": "https://h.test/api/a", "status": 200},   # dup of A
    {"reqid": 11, "method": "GET", "url": "https://h.test/api/b", "status": 200},   # Burp-only
    {"reqid": 12, "method": "GET", "url": "https://evil.test/x", "status": 200},    # out
]
BURP_DET = {
    10: {"url": "https://h.test/api/a", "headers": {}},
    11: {"url": "https://h.test/api/b", "headers": {"Cookie": "sid=burp"}},
    12: {"url": "https://evil.test/x", "headers": {"Cookie": "leak=1"}},
}


def test_merge_dedups_across_sources_and_adds_burp_only():
    cdp = _Source(CDP_ROWS, CDP_DET)
    burp = _Source(BURP_ROWS, BURP_DET)
    out = copilot.observe_once(cdp, in_scope_fn=_in_scope, origin_apex="h.test",
                               apex_dir="/t", save_fn=lambda *a, **k: None,
                               extra_sources=[burp])
    urls = {(s["url"], s["in_scope"]) for s in out["surface"]}
    assert ("https://h.test/api/a", True) in urls        # from CDP
    assert ("https://h.test/api/b", True) in urls        # Burp-only, merged in
    assert ("https://evil.test/x", False) in urls        # out-of-scope kept + tagged
    # endpoint A appears once despite both sources having it
    assert sum(1 for s in out["surface"] if s["url"] == "https://h.test/api/a") == 1


def test_merge_never_fetches_out_of_scope_detail():
    burp = _Source(BURP_ROWS, BURP_DET)
    copilot.observe_once(_Source([], {}), in_scope_fn=_in_scope, origin_apex="h.test",
                         apex_dir="/t", save_fn=lambda *a, **k: None, extra_sources=[burp])
    assert 12 not in burp.detail_calls                   # out-of-scope reqid never fetched


def test_merge_harvests_authcontext_from_any_in_scope_source():
    saved = {}
    burp = _Source(BURP_ROWS, BURP_DET)
    out = copilot.observe_once(_Source([], {}), in_scope_fn=_in_scope, origin_apex="h.test",
                               apex_dir="/t", save_fn=lambda apex_dir, ctx: saved.update(ctx),
                               extra_sources=[burp])
    assert saved.get("cookies", {}).get("sid") == "burp"  # harvested from Burp's in-scope detail
    assert out["authcontext_saved"] == "copilot"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_copilot_observe_merge.py -v`
Expected: FAIL — `observe_once() got an unexpected keyword argument 'extra_sources'`.

- [ ] **Step 3: Refactor `observe_once` in `agent/copilot.py`**

Replace the current single-source body with a source-loop (KEEP the exact scope-tag / redact / dedup / in-scope-only-harvest semantics — this is a refactor that adds sources, not a behavior change for the single-source case). The current function is:

```python
def observe_once(backend, *, in_scope_fn, origin_apex, apex_dir,
                 session_name="copilot", save_fn=None) -> dict:
    ...single loop over backend.observe_network()...
```

Change it to:

```python
def observe_once(backend, *, in_scope_fn, origin_apex, apex_dir,
                 session_name="copilot", save_fn=None, extra_sources=None) -> dict:
    """One read-only observation pass merging the primary backend + any extra
    TrafficSources (SP4 §4 Burp redundancy). Scope-tagged surface (dedup by
    endpoint_key ACROSS sources, out-of-scope kept-and-tagged); AuthContext harvested
    from the in-scope requests of ANY source (per-source detail fetch, since reqid
    namespaces differ). Persisted iff non-empty."""
    seen: set = set()
    surface: list[dict] = []
    detail_reqs: list[dict] = []
    for source in [backend, *(extra_sources or [])]:
        for r in source.observe_network() or []:
            ep = crawl_mod.to_endpoint(r)
            if ep is None:
                continue
            key = crawl_mod.endpoint_key(ep)
            if key in seen:
                continue
            seen.add(key)
            ep["in_scope"] = bool(in_scope_fn(ep["url"]))
            ep["url"] = crawl_mod._redact_query_creds(ep["url"])
            surface.append(ep)
            if ep["in_scope"]:
                try:
                    detail_reqs.append(source.get_request(r.get("reqid")))
                except Exception:
                    pass          # one bad detail never sinks the observation
    ctx = B.capture_session(detail_reqs, name=session_name, origin_apex=origin_apex)
    saved = None
    if ctx.get("cookies") or ctx.get("headers"):
        (save_fn or B.save_capture)(apex_dir, ctx)
        saved = session_name
    return {"surface": surface, "authcontext_saved": saved}
```

> Implementer note: preserve the `_redact_query_creds` on `ep["url"]` (the SP4-s1 final-review secrecy fix) and the exact `in_scope`-guarded detail fetch (the Slice-1 safety guard). This step MERGES sources into that existing logic; it must not change single-source behavior. Confirm the existing Slice-1 observe tests (`agent/tests/test_copilot_observe.py`) still pass unchanged.

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_copilot_observe_merge.py agent/tests/test_copilot_observe.py -v`
Expected: 3 new + the existing Slice-1 observe tests all pass (single-source behavior unchanged).

- [ ] **Step 5: Commit**

```bash
git add agent/copilot.py agent/tests/test_copilot_observe_merge.py
git commit -m "feat(sp4): observe_once merges extra TrafficSources (Burp) — cross-source endpoint dedup"
```

---

### Task 3: co-pilot Burp readiness + wiring

**Files:**
- Modify: `agent/copilot.py` (add `burp_source_if_ready` + thread `extra_sources` through `run`)
- Test: `agent/tests/test_copilot_burp_ready.py`

**Interfaces:**
- Consumes: `preflight.burp_ready`, `browser_backend.BurpBackend`.
- Produces:
  - `copilot.burp_source_if_ready(*, burp_url=None, history_fn=None, detail_fn=None, ready_fn=None) -> BurpBackend | None` — returns a `BurpBackend` when Burp is ready (via `ready_fn` or `preflight.burp_ready`), else `None`. `history_fn`/`detail_fn` are the (deferred) live Burp-MCP seams; when omitted, a live default `_burp_live_fns(burp_url)` is used (`# pragma: no cover`).
  - `run` builds `extra_sources = [s for s in [burp_source_if_ready(...)] if s]` and passes it to `observe_once`.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_copilot_burp_ready.py`:

```python
from amaterasu.agent import copilot
from amaterasu.agent.browser_backend import BurpBackend


def test_returns_none_when_burp_not_ready():
    src = copilot.burp_source_if_ready(ready_fn=lambda: False,
                                       history_fn=lambda: [], detail_fn=lambda r: {})
    assert src is None


def test_returns_burp_backend_when_ready():
    src = copilot.burp_source_if_ready(ready_fn=lambda: True,
                                       history_fn=lambda: [], detail_fn=lambda r: {})
    assert isinstance(src, BurpBackend)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_copilot_burp_ready.py -v`
Expected: FAIL — `module 'copilot' has no attribute 'burp_source_if_ready'`.

- [ ] **Step 3: Implement in `agent/copilot.py`**

Append:

```python
def burp_source_if_ready(*, burp_url=None, history_fn=None, detail_fn=None,
                         ready_fn=None) -> "object | None":
    """A BurpBackend TrafficSource when Burp is reachable+configured, else None (the
    co-pilot simply runs without the redundant channel). ready_fn defaults to
    preflight.burp_ready; history_fn/detail_fn default to the live Burp-MCP seam."""
    from amaterasu.agent.browser_backend import BurpBackend
    ready = ready_fn or (lambda: _burp_ready(burp_url))
    if not ready():
        return None
    if history_fn is None or detail_fn is None:
        history_fn, detail_fn = _burp_live_fns(burp_url)
    return BurpBackend(history_fn, detail_fn)


def _burp_ready(burp_url) -> bool:  # pragma: no cover - thin live wrapper
    import os
    from amaterasu.agent import preflight
    url = burp_url or os.environ.get("BURP_MCP_URL", "http://localhost:9876")
    return preflight.burp_ready(url)


def _burp_live_fns(burp_url):  # pragma: no cover - deferred live seam
    """The real Burp-MCP SSE history/detail readers, normalized to the co-pilot's
    {reqid,method,url,status} / {url,headers} shapes. DEFERRED live-wiring: connect to
    the Burp MCP SSE endpoint, call its proxy-history + request-detail tools, and map
    Burp's output format (unknown in this repo) into those shapes. Finalized in the
    Slice-3 live smoke, mirroring how SP1/SP2 wired their live browser seams."""
    raise NotImplementedError(
        "Burp live traffic seam — wire the Burp MCP SSE proxy-history reader here "
        "(deferred to the live smoke; see the slice-3 plan).")
```

- [ ] **Step 4: Thread `extra_sources` into `run`**

In `agent/copilot.py`'s `run` (`# pragma: no cover` seam), build the Burp source once and pass it to the observe path. In the `else` (observe/suggest) branch, change the `observe_once(...)` call to include `extra_sources`:

```python
    burp = burp_source_if_ready()          # None unless Burp is up + configured
    extra = [s for s in [burp] if s]
    ...
            else:
                obs = observe_once(backend, in_scope_fn=in_scope_fn,
                                   origin_apex=origin_apex, apex_dir=apex_dir,
                                   extra_sources=extra)
                cards = suggest(obs["surface"], provider=provider, query_fn=query_fn)
                write_copilot_snapshot(apex_dir, obs["surface"], cards)
```

> Implementer note: `run`/`main` are `# pragma: no cover`. Build `burp` once before the loop (not per-iteration). The drive-loop branch does not need Burp (it drives via the primary backend); only the observe/suggest branch merges the redundant source. Keep the change additive and minimal.

- [ ] **Step 5: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_copilot_burp_ready.py -v`
Expected: 2 passed.

- [ ] **Step 6: Run the full agent suite**

Run: `python3 -m pytest agent/tests`
Expected: all pass (additive; the merge refactor preserved single-source behavior).

- [ ] **Step 7: Commit**

```bash
git add agent/copilot.py agent/tests/test_copilot_burp_ready.py
git commit -m "feat(sp4): co-pilot attaches Burp as a redundant TrafficSource when ready (live seam deferred)"
```

---

## Slice 3 Definition of Done

- `python3 -m pytest agent/tests` — full agent suite green.
- `TrafficSource` protocol split; `BurpBackend` = read-only adapter over injected seams (no speculative parser, no driving methods).
- `observe_once(extra_sources=...)` merges CDP + Burp traffic, cross-source dedup by `endpoint_key`, out-of-scope kept-and-tagged, in-scope-only AuthContext harvest per source; single-source behavior unchanged (Slice-1 tests green).
- `burp_source_if_ready` returns a `BurpBackend` when Burp is ready (reusing `preflight.burp_ready`), else `None`; `run` merges it when present.
- **Deferred (documented live smoke, not unit-tested):** `_burp_live_fns` — the real Burp-MCP SSE proxy-history reader + Burp-format normalization; the end-to-end where real Burp history backfills the co-pilot surface on a bot-blocked host.
- **Not in this slice:** Burp interception (modifying requests in-flight); the Lightpanda backend.

## Self-Review

- **Spec coverage (§4, §6 Slice 3):** `TrafficSource` split ✓ T1; `BurpBackend` behind the seam, injected (no speculative parser) ✓ T1; merge deduped by `endpoint_key` ✓ T2; Burp readiness via `preflight.burp_ready` ✓ T3; preflight already-resolved (not re-done) ✓ (constraint); intercept deferred ✓ (constraint). 
- **Placeholder scan:** none — complete code in every step. `_burp_live_fns` is a `# pragma: no cover` seam that RAISES `NotImplementedError` with a clear message (the deferred live wiring), not a silent stub — the offline path (readiness decision + adapter + merge) is fully implemented + tested; the live Burp format is honestly deferred, exactly like SP1/SP2's live seams.
- **Type consistency:** `TrafficSource.observe_network -> [{reqid,method,url,status}]` and `get_request(ref) -> {url,headers}` match what `CDPBackend`/`AgentBrowserBackend` already return and what `observe_once` + `capture_session` consume. `BurpBackend(history_fn, detail_fn)` returns those exact shapes. `observe_once`'s new `extra_sources` is a list of `TrafficSource`; the source-loop fetches detail from the same source (reqid stays within its namespace). `burp_source_if_ready -> BurpBackend | None`; `run` filters `None` before passing `extra_sources`.
