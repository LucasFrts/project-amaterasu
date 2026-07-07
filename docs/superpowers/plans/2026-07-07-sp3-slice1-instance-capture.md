# SP3 Slice 1 — Concrete-instance capture + dual-context driver — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Capture concrete, object-scoped request instances (real object ids, identity-stripped headers, baseline response) per AuthContext while crawling, so SP3's later slices can replay them cross-account.

**Architecture:** Extend the existing SP2 `agent/crawl.py` with pure, offline-testable capture functions (`is_object_scoped`, `to_instance`, `harvest_instances`, `persist_instances` / `load_instances`) and a `capture_contexts` driver that runs the SP2 `crawl_host` once per named context over an injected per-context browser factory. The live per-context browser (its own `--userDataDir`) is an injected seam wired in slice 4 — this slice ships deterministic code + offline tests only, matching how SP2 slices landed.

**Tech Stack:** Python 3, pytest. No new dependencies. Reuses `crawl.to_endpoint` / `endpoint_key` / `normalize_path` / `crawl_host`, `session.py`, and the `targets/<apex>/` gitignored state tree.

## Global Constraints

- **Package rooting:** every import is `amaterasu.<sub>` (e.g. `from amaterasu.agent import crawl`). Tests run **from inside the repo** (`cd amaterasu && python3 -m pytest agent/tests/...`); `conftest.py` roots imports — no `PYTHONPATH`.
- **Secret hygiene:** instances DO store real object ids in the URL/body (required to replay), but **identity headers are stripped** (`Cookie`, `Authorization`, CSRF/API-key headers) — they are re-injected from an `AuthContext` at replay time. All instance data lives under gitignored `targets/<apex>/replay/<context>/`.
- **Determinism + injectable seams:** all browser I/O is behind injected `driver_factory` / `detail_factory` seams so `--mock` and tests stay honest. No live browser call in this slice.
- **Constants, not env:** new tunables go in `agent/config.py` (same policy as `CRAWL_*`).
- **Fail-open:** a per-request detail fetch that errors yields an empty detail, never raises.
- **Spec:** `docs/superpowers/specs/2026-07-07-sp3-stateful-replay-harness-design.md` §4.2.

---

### Task 1: Object-scoped detection + config constants

**Files:**
- Modify: `agent/config.py` (append constants near the `CRAWL_*` block, ~line 69)
- Modify: `agent/crawl.py` (add `endpoint_key_str`, `_is_ref_key`, `is_object_scoped`; import the new constants)
- Test: `agent/tests/test_replay_capture.py` (create)

**Interfaces:**
- Consumes: `crawl.normalize_path(path)->str`, `crawl.endpoint_key(ep)->tuple`, `crawl.to_endpoint(rec)->dict|None` (existing).
- Produces:
  - `crawl.endpoint_key_str(ep: dict) -> str` — stable json-safe key `"GET /api/orders/:id (params)"`.
  - `crawl.is_object_scoped(ep: dict) -> bool` — True when the endpoint carries an object ref (`:id` path segment or a ref-looking param).
  - `config.OBJECT_REF_KEYS: tuple[str, ...]`, `config.MAX_REPLAY_INSTANCES: int`.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_replay_capture.py`:

```python
from amaterasu.agent import crawl


def test_endpoint_key_str_is_stable_and_templated():
    ep = {"method": "get", "path": "/api/orders/8412", "params": ["id"]}
    assert crawl.endpoint_key_str(ep) == "GET /api/orders/:id (id)"


def test_is_object_scoped_true_on_id_path():
    ep = crawl.to_endpoint({"url": "https://x.test/api/orders/8412", "method": "GET"})
    assert crawl.is_object_scoped(ep) is True


def test_is_object_scoped_true_on_ref_param():
    ep = crawl.to_endpoint({"url": "https://x.test/api/get?order_id=5", "method": "GET"})
    assert crawl.is_object_scoped(ep) is True


def test_is_object_scoped_false_on_plain_page():
    ep = crawl.to_endpoint({"url": "https://x.test/about", "method": "GET"})
    assert crawl.is_object_scoped(ep) is False
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_replay_capture.py -v`
Expected: FAIL — `AttributeError: module 'amaterasu.agent.crawl' has no attribute 'endpoint_key_str'`.

- [ ] **Step 3: Add the config constants**

In `agent/config.py`, after the `FLOW_WALK_MAX_CLICKS` line (~69):

```python
# ── SP3 §4.2 replay instance capture ─────────────────────────────────────────
OBJECT_REF_KEYS = ("id", "uuid", "guid", "ref", "token", "order", "account",
                   "user", "uid", "key", "object", "file", "doc")
MAX_REPLAY_INSTANCES = 40      # per-host cap on captured object-scoped instances
```

- [ ] **Step 4: Implement the detection helpers**

In `agent/crawl.py`, update the config import (line ~13) to add the new names:

```python
from amaterasu.agent.config import (CRAWL_MAX_DEPTH, CRAWL_PER_PAGE_REQUESTS,
                                    CRAWL_TIMEOUT_S, DS_API_TIMEOUT,
                                    FLOW_WALK_MAX_CLICKS, MAX_REPLAY_INSTANCES,
                                    OBJECT_REF_KEYS)
```

Add, right after `endpoint_key` (~line 40):

```python
def endpoint_key_str(ep: dict) -> str:
    """Json-safe stable rendering of endpoint_key: 'METHOD /norm/path (p1,p2)'."""
    method, path, params = endpoint_key(ep)
    return f"{method} {path} ({','.join(params)})"


def _is_ref_key(key: str) -> bool:
    k = (key or "").lower()
    return k in OBJECT_REF_KEYS or k == "id" or k.endswith("_id")


def is_object_scoped(ep: dict) -> bool:
    """True when the endpoint carries an object reference: its path took an :id
    template segment, or it has a ref-looking query/body param."""
    if ":id" in normalize_path(str(ep.get("path", "") or "")):
        return True
    return any(_is_ref_key(p) for p in (ep.get("params") or []))
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_replay_capture.py -v`
Expected: 4 passed.

- [ ] **Step 6: Commit**

```bash
git add agent/config.py agent/crawl.py agent/tests/test_replay_capture.py
git commit -m "feat(sp3): object-scoped endpoint detection + replay config constants"
```

---

### Task 2: Instance builder (identity strip + baseline)

**Files:**
- Modify: `agent/crawl.py` (add `_strip_identity_headers`, `to_instance`)
- Test: `agent/tests/test_replay_capture.py` (append)

**Interfaces:**
- Consumes: `crawl.to_endpoint`, `crawl.is_object_scoped`, `crawl.endpoint_key_str` (Task 1).
- Produces:
  - `crawl.to_instance(rec: dict, *, captured_as: str, detail_fn=None) -> dict | None`.
    `detail_fn(rec) -> {"headers": dict, "body": str|None, "resp_body": str}` is an
    injected per-request detail seam (fail-open). Returns `None` for non-object-scoped
    records. The returned instance dict has keys:
    `method, url, headers, body, endpoint_key, captured_as, baseline_status,
    baseline_len, baseline_body`.

- [ ] **Step 1: Write the failing test**

Append to `agent/tests/test_replay_capture.py`:

```python
def _detail(headers=None, body=None, resp_body=""):
    def fn(rec):
        return {"headers": headers or {}, "body": body, "resp_body": resp_body}
    return fn


def test_to_instance_strips_identity_headers_keeps_real_url():
    rec = {"url": "https://x.test/api/orders/8412", "method": "GET", "status": 200}
    detail = _detail(headers={"Cookie": "sid=A", "Authorization": "Bearer A",
                              "Accept": "application/json"},
                     resp_body='{"id":8412,"owner":"A"}')
    inst = crawl.to_instance(rec, captured_as="userA", detail_fn=detail)
    assert inst["url"] == "https://x.test/api/orders/8412"      # real id kept
    assert "Cookie" not in inst["headers"]                       # identity stripped
    assert "Authorization" not in inst["headers"]
    assert inst["headers"]["Accept"] == "application/json"       # neutral kept
    assert inst["captured_as"] == "userA"
    assert inst["baseline_status"] == 200
    assert inst["baseline_len"] == len('{"id":8412,"owner":"A"}')
    assert inst["baseline_body"] == '{"id":8412,"owner":"A"}'
    assert inst["endpoint_key"] == "GET /api/orders/:id ()"


def test_to_instance_none_on_plain_page():
    rec = {"url": "https://x.test/about", "method": "GET", "status": 200}
    assert crawl.to_instance(rec, captured_as="userA") is None


def test_to_instance_fail_open_on_detail_error():
    def boom(rec):
        raise RuntimeError("browser gone")
    rec = {"url": "https://x.test/api/orders/8412", "method": "GET", "status": 200}
    inst = crawl.to_instance(rec, captured_as="userA", detail_fn=boom)
    assert inst is not None and inst["headers"] == {} and inst["baseline_len"] == 0
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_replay_capture.py -k to_instance -v`
Expected: FAIL — `has no attribute 'to_instance'`.

- [ ] **Step 3: Implement**

In `agent/crawl.py`, after `is_object_scoped`:

```python
_IDENTITY_HEADERS = frozenset({"cookie", "authorization", "x-csrf-token",
                               "x-xsrf-token", "x-auth-token", "x-api-key",
                               "x-access-token"})


def _strip_identity_headers(headers: dict) -> dict:
    """Drop request headers carrying the capturing identity; they are re-injected
    from the chosen AuthContext at replay time (SP3 §4.2)."""
    return {k: v for k, v in (headers or {}).items()
            if str(k).lower() not in _IDENTITY_HEADERS}


def to_instance(rec: dict, *, captured_as: str, detail_fn=None) -> dict | None:
    """Build a concrete, identity-neutral replay instance from a network record.
    Returns None unless the endpoint is object-scoped. detail_fn(rec) supplies the
    real request headers/body + response body; it is fail-open (errors -> empty)."""
    ep = to_endpoint(rec)
    if ep is None or not is_object_scoped(ep):
        return None
    detail = {}
    if detail_fn is not None:
        try:
            detail = detail_fn(rec) or {}
        except Exception:
            detail = {}
    resp_body = str(detail.get("resp_body", "") or "")
    return {
        "method": ep["method"].upper(),
        "url": ep["url"],
        "headers": _strip_identity_headers(detail.get("headers") or {}),
        "body": detail.get("body"),
        "endpoint_key": endpoint_key_str(ep),
        "captured_as": captured_as,
        "baseline_status": ep["status"],
        "baseline_len": len(resp_body),
        "baseline_body": resp_body,
    }
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_replay_capture.py -v`
Expected: all passed (7 total).

- [ ] **Step 5: Commit**

```bash
git add agent/crawl.py agent/tests/test_replay_capture.py
git commit -m "feat(sp3): to_instance builder — identity-stripped, baseline-carrying"
```

---

### Task 3: Instance harvest (filter + dedup + cap)

**Files:**
- Modify: `agent/crawl.py` (add `harvest_instances`)
- Test: `agent/tests/test_replay_capture.py` (append)

**Interfaces:**
- Consumes: `crawl.to_instance` (Task 2), `config.MAX_REPLAY_INSTANCES` (Task 1).
- Produces:
  - `crawl.harvest_instances(records: list[dict], in_scope_fn, *, captured_as: str,
    detail_fn=None, cap: int|None=None) -> list[dict]` — in-scope + object-scoped
    only, deduped by `endpoint_key`, first concrete instance per key, capped at
    `cap` (default `MAX_REPLAY_INSTANCES`).

- [ ] **Step 1: Write the failing test**

Append to `agent/tests/test_replay_capture.py`:

```python
def test_harvest_instances_scopes_dedups_caps():
    recs = [
        {"url": "https://x.test/api/orders/1", "method": "GET", "status": 200},
        {"url": "https://x.test/api/orders/2", "method": "GET", "status": 200},  # same key -> dedup
        {"url": "https://evil.test/api/orders/9", "method": "GET", "status": 200},  # out of scope
        {"url": "https://x.test/about", "method": "GET", "status": 200},          # not object-scoped
        {"url": "https://x.test/api/users/7", "method": "GET", "status": 200},
    ]
    in_scope = lambda u: "x.test" in u
    out = crawl.harvest_instances(recs, in_scope, captured_as="userA")
    keys = {i["endpoint_key"] for i in out}
    assert keys == {"GET /api/orders/:id ()", "GET /api/users/:id ()"}
    assert len(out) == 2


def test_harvest_instances_respects_cap():
    # distinct param NAME per record -> distinct endpoint_key, so dedup won't
    # collapse them and the cap is what bites.
    recs = [{"url": f"https://x.test/api/orders/{n}?p{n}=1", "method": "GET",
             "status": 200} for n in range(10)]
    out = crawl.harvest_instances(recs, lambda u: True, captured_as="userA", cap=3)
    assert len(out) == 3
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_replay_capture.py -k harvest_instances -v`
Expected: FAIL — `has no attribute 'harvest_instances'`.

- [ ] **Step 3: Implement**

In `agent/crawl.py`, after `to_instance`:

```python
def harvest_instances(records: list[dict], in_scope_fn, *, captured_as: str,
                      detail_fn=None, cap: int | None = None) -> list[dict]:
    """Concrete object-scoped instances from network records: in-scope only,
    deduped by endpoint_key (first instance per key), capped."""
    cap = MAX_REPLAY_INSTANCES if cap is None else cap
    seen: set = set()
    out: list[dict] = []
    for rec in records or []:
        url = str(rec.get("url", "") or "")
        if not url or not in_scope_fn(url):
            continue
        inst = to_instance(rec, captured_as=captured_as, detail_fn=detail_fn)
        if inst is None or inst["endpoint_key"] in seen:
            continue
        seen.add(inst["endpoint_key"])
        out.append(inst)
        if len(out) >= cap:
            break
    return out
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_replay_capture.py -v`
Expected: all passed (9 total).

- [ ] **Step 5: Commit**

```bash
git add agent/crawl.py agent/tests/test_replay_capture.py
git commit -m "feat(sp3): harvest_instances — scope + dedup + cap"
```

---

### Task 4: Persistence (jsonl + bodies on disk)

**Files:**
- Modify: `agent/crawl.py` (add `import hashlib`, `_replay_dir`, `persist_instances`, `load_instances`)
- Test: `agent/tests/test_replay_capture.py` (append)

**Interfaces:**
- Consumes: instance dicts from `harvest_instances` (Task 3).
- Produces:
  - `crawl.persist_instances(apex_dir, context: str, instances: list[dict]) -> Path`
    — writes `targets/<apex>/replay/<context>/instances.jsonl` with each
    `baseline_body` moved to `bodies/<hash>.txt` and replaced by `baseline_body_ref`.
  - `crawl.load_instances(apex_dir, context: str) -> list[dict]` — inverse read
    (returns [] when absent).

- [ ] **Step 1: Write the failing test**

Append to `agent/tests/test_replay_capture.py`:

```python
def test_persist_and_load_roundtrip(tmp_path):
    instances = [{
        "method": "GET", "url": "https://x.test/api/orders/8412",
        "headers": {"Accept": "application/json"}, "body": None,
        "endpoint_key": "GET /api/orders/:id ()", "captured_as": "userA",
        "baseline_status": 200, "baseline_len": 5, "baseline_body": "hello",
    }]
    p = crawl.persist_instances(tmp_path, "userA", instances)
    assert p.exists() and p.name == "instances.jsonl"

    loaded = crawl.load_instances(tmp_path, "userA")
    assert len(loaded) == 1
    row = loaded[0]
    assert row["url"] == "https://x.test/api/orders/8412"
    assert "baseline_body" not in row                 # body offloaded to disk
    from pathlib import Path
    assert Path(row["baseline_body_ref"]).read_text() == "hello"


def test_load_instances_absent_returns_empty(tmp_path):
    assert crawl.load_instances(tmp_path, "nobody") == []
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_replay_capture.py -k persist -v`
Expected: FAIL — `has no attribute 'persist_instances'`.

- [ ] **Step 3: Implement**

In `agent/crawl.py`, add `import hashlib` to the top import block (after `import re`), then after `load_instances`' neighbours (place near the other persistence-free helpers, e.g. after `harvest_instances`):

```python
def _replay_dir(apex_dir, context: str) -> Path:
    return Path(apex_dir) / "replay" / context


def persist_instances(apex_dir, context: str, instances: list[dict]) -> Path:
    """Write instances to targets/<apex>/replay/<context>/instances.jsonl; the
    baseline body of each is offloaded to bodies/<hash>.txt and replaced by
    baseline_body_ref (keeps the jsonl small + bodies addressable for diffing)."""
    d = _replay_dir(apex_dir, context)
    bodies = d / "bodies"
    bodies.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    for inst in instances:
        rec = dict(inst)
        body = rec.pop("baseline_body", "") or ""
        h = hashlib.sha256(
            f"{rec.get('method','')} {rec.get('url','')}".encode()).hexdigest()[:16]
        bp = bodies / f"{h}.txt"
        bp.write_text(body, encoding="utf-8")
        rec["baseline_body_ref"] = str(bp)
        lines.append(_json.dumps(rec))
    p = d / "instances.jsonl"
    p.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return p


def load_instances(apex_dir, context: str) -> list[dict]:
    p = _replay_dir(apex_dir, context) / "instances.jsonl"
    if not p.exists():
        return []
    out: list[dict] = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(_json.loads(line))
    return out
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_replay_capture.py -v`
Expected: all passed (11 total).

- [ ] **Step 5: Commit**

```bash
git add agent/crawl.py agent/tests/test_replay_capture.py
git commit -m "feat(sp3): persist/load replay instances (jsonl + bodies on disk)"
```

---

### Task 5: Dual-context capture driver

**Files:**
- Modify: `agent/crawl.py` (add `"records"` to `crawl_host` return; add `capture_contexts`)
- Test: `agent/tests/test_replay_capture.py` (append)

**Interfaces:**
- Consumes: `crawl.crawl_host` (existing), `crawl.harvest_instances` (Task 3),
  `crawl.persist_instances` (Task 4).
- Produces:
  - `crawl_host(...)` return dict gains a `"records"` key (the raw network records
    it already collected) — additive, existing callers unaffected.
  - `crawl.capture_contexts(host: str, *, apex_dir, in_scope_fn, contexts: list[str],
    driver_factory, detail_factory=None, max_depth=None) -> dict[str, Path]` —
    for each context name, crawl the host over `driver_factory(context)` (a
    per-context browser, e.g. its own `--userDataDir`), harvest object-scoped
    instances (using `detail_factory(context)` for per-request detail, if given),
    persist them, and return `{context: instances_path}`. The live per-context
    browser factory is the injected seam wired in slice 4.

- [ ] **Step 1: Write the failing test**

Append to `agent/tests/test_replay_capture.py`:

```python
def _fake_driver(records, routes=None):
    routes = routes or []
    served = {"routes": routes}

    def driver(action, arg):
        if action == "records":
            return records
        if action == "routes":
            served_routes, served["routes"] = served["routes"], []
            return served_routes
        return None
    return driver


def test_crawl_host_returns_records():
    recs = [{"url": "https://x.test/api/orders/1", "method": "GET", "status": 200}]
    res = crawl.crawl_host("x.test", in_scope_fn=lambda u: True,
                           driver_fn=_fake_driver(recs), max_depth=0)
    assert res["records"] == recs


def test_capture_contexts_persists_per_context(tmp_path):
    recs_a = [{"url": "https://x.test/api/orders/1", "method": "GET", "status": 200}]
    recs_b = [{"url": "https://x.test/api/orders/2", "method": "GET", "status": 200}]
    drivers = {"userA": _fake_driver(recs_a), "userB": _fake_driver(recs_b)}

    out = crawl.capture_contexts(
        "x.test", apex_dir=tmp_path, in_scope_fn=lambda u: "x.test" in u,
        contexts=["userA", "userB"],
        driver_factory=lambda ctx: drivers[ctx], max_depth=0)

    assert set(out) == {"userA", "userB"}
    a = crawl.load_instances(tmp_path, "userA")
    b = crawl.load_instances(tmp_path, "userB")
    assert len(a) == 1 and a[0]["captured_as"] == "userA"
    assert len(b) == 1 and b[0]["captured_as"] == "userB"
    assert a[0]["url"].endswith("/orders/1") and b[0]["url"].endswith("/orders/2")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_replay_capture.py -k "records or capture_contexts" -v`
Expected: FAIL — `KeyError: 'records'` then `has no attribute 'capture_contexts'`.

- [ ] **Step 3: Add `records` to `crawl_host` return**

In `agent/crawl.py`, change the `crawl_host` return (currently ~line 98):

```python
    return {"host": host, "endpoints": harvest_endpoints(records, in_scope_fn),
            "routes": routes, "bundles": collect_js_bundles(records, in_scope_fn),
            "records": records}
```

- [ ] **Step 4: Implement `capture_contexts`**

In `agent/crawl.py`, after `crawl_host`:

```python
def capture_contexts(host: str, *, apex_dir, in_scope_fn, contexts: list[str],
                     driver_factory, detail_factory=None,
                     max_depth=None) -> dict:
    """Drive a per-context crawl of `host` for each named AuthContext and persist
    its object-scoped request instances (SP3 §4.2 dual-context capture).
    driver_factory(context) -> driver_fn; detail_factory(context) -> detail_fn (or
    None). The live per-context browser (own --userDataDir profile) is the injected
    factory seam. Returns {context: instances_path}. Fail-open per context."""
    out: dict = {}
    for ctx in contexts or []:
        try:
            driver_fn = driver_factory(ctx)
            detail_fn = detail_factory(ctx) if detail_factory else None
            res = crawl_host(host, in_scope_fn=in_scope_fn, driver_fn=driver_fn,
                             max_depth=max_depth)
            instances = harvest_instances(res.get("records", []), in_scope_fn,
                                          captured_as=ctx, detail_fn=detail_fn)
            out[ctx] = persist_instances(apex_dir, ctx, instances)
        except Exception as exc:  # fail-open: one bad context never sinks the rest
            print(f"capture_contexts: context {ctx!r} failed ({exc!r}); skipped")
    return out
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_replay_capture.py -v`
Expected: all passed (13 total).

- [ ] **Step 6: Run the full agent suite (no regressions)**

Run: `python3 -m pytest agent/tests`
Expected: all pass — the SP2 crawl tests still green (the `crawl_host` change is additive), plus the 13 new tests.

- [ ] **Step 7: Commit**

```bash
git add agent/crawl.py agent/tests/test_replay_capture.py
git commit -m "feat(sp3): dual-context capture driver over injected browser factory"
```

---

## Slice-1 Definition of Done

- `python3 -m pytest agent/tests/test_replay_capture.py` — 13 passed.
- `python3 -m pytest agent/tests` — full agent suite green (no SP2 regression).
- `agent/crawl.py` exports: `endpoint_key_str`, `is_object_scoped`, `to_instance`,
  `harvest_instances`, `persist_instances`, `load_instances`, `capture_contexts`;
  `crawl_host` returns `records`.
- Object-scoped instances persist to `targets/<apex>/replay/<context>/instances.jsonl`
  (+ `bodies/`), identity headers stripped, real object ids preserved.
- **Deferred to later slices (unchanged):** the live per-context browser factory
  (`driver_factory`/`detail_factory` real implementations, per-context `--userDataDir`)
  — slice 4 live wiring; the replay engine + diff — slice 2; race — slice 3.

## Self-Review

- **Spec coverage (§4.2):** object-scoped detection ✓ (T1), identity-stripped capture with baseline ✓ (T2), dedup-by-endpoint_key + `MAX_REPLAY_INSTANCES` cap ✓ (T3), `instances.jsonl` per-context persistence with bodies offloaded ✓ (T4), dual-context driver with per-context browser as an injected seam ✓ (T5). The concrete `--userDataDir`-per-context live factory is explicitly slice-4 (matches spec §7 slice ordering — slice 1 is capture, wiring is slice 4).
- **Placeholder scan:** none — every step has full code + exact commands.
- **Type consistency:** `endpoint_key_str` returns the same `"GET /api/orders/:id ()"`
  string used as `endpoint_key` in instances (T2) and as the dedup key (T3) and the
  loaded row key (T4). `capture_contexts` consumes `crawl_host`'s new `records` (T5).
  `detail_fn(rec) -> {"headers","body","resp_body"}` is consistent across T2/T3/T5.
