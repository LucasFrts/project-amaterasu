# SP3 Slice 4a — Replay sweep core (deterministic) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn the captured dual-context instances (slice 1) + the replay/diff/race engine (slices 2-3) into a deterministic **sweep** that emits ranked `replay_case` candidates into the hunt worklist — closing the carried-forward false-positive and secret-hygiene gaps along the way.

**Architecture:** `replay.sweep` loads both contexts' captured instances, replays each owner instance as the OTHER identity (cross) and unauth, and scores with `diff.classify` — now hardened by the **own-object control** (the OTHER context's own captured baseline at the same endpoint), which is the real different-owner discriminator. `replay.cases_to_surface` maps verdicts to blackboard surface items. All network stays behind the injected `send_fn` (real egress is slice 4b), so the whole sweep is offline-testable. Race is opt-in per-endpoint (non-idempotent only) via an injected `burst_fn`, so a read-only GET can never score a false race. The MCP tool + skill (4b) and the `auth_hunt` phase (4c) build on this.

**Tech Stack:** Python 3, pytest. No new deps. Builds on `agent/crawl.py` (slices 1-2), `agent/replay.py` + `agent/diff.py` (slices 2-3), `agent/session.py`, `agent/config.py`.

## Global Constraints

- **Package rooting:** imports are `amaterasu.agent.*`. Tests run **from inside the repo** (`cd amaterasu && python3 -m pytest agent/tests/...`); `conftest.py` roots imports — no `PYTHONPATH`.
- **Determinism + injected seams:** `sweep` takes an injected `send_fn` and optional `burst_fn`; no network in this slice. `--mock`/tests use fakes.
- **Own-object control (the key correctness fix):** an IDOR is `strong` only when the cross response matches the OWNER's baseline **and** the OTHER identity is NOT merely seeing its own object. When the other context captured the same endpoint, `own_other_body` (its baseline) is the discriminator — a cross response that looks like the replayer's own object is downgraded to `none`.
- **Race eligibility (closes the slice-3 false-strong):** `sweep` only runs a burst for a **non-idempotent** method (`config.NON_IDEMPOTENT_METHODS`) AND only when a `burst_fn` is injected AND `confirm=True`. A read-only GET is never bursted.
- **Secret hygiene:** captured instances must not persist auth secrets. Identity headers were already stripped (slice 1); this slice adds (a) `extra_strip` for the AuthContext's own bespoke header names and (b) query-credential redaction (`access_token`, `sig`, …) — object/share refs (`id`, `ref`, `token`) are kept for replay.
- **Fail-open:** a bad instance/context never sinks the sweep.
- **Spec:** `docs/superpowers/specs/2026-07-07-sp3-stateful-replay-harness-design.md` §4.3-§4.6.

---

### Task 1: Capture security hardening (extra-strip + query-cred redaction)

**Files:**
- Modify: `agent/config.py` (add `REDACT_QUERY_KEYS` in the SP3 §4.2 block)
- Modify: `agent/crawl.py` (`_strip_identity_headers` extra arg; `_redact_query_creds`; thread `extra_strip` through `to_instance`/`harvest_instances`/`capture_contexts`)
- Test: `agent/tests/test_replay_capture.py` (append)

**Interfaces:**
- Consumes: `config.REDACT_QUERY_KEYS`, `session.load` (existing).
- Produces:
  - `crawl._strip_identity_headers(headers, extra=None) -> dict`.
  - `crawl._redact_query_creds(url: str) -> str`.
  - `crawl.to_instance(rec, *, captured_as, detail_fn=None, extra_strip=None)`.
  - `crawl.harvest_instances(records, in_scope_fn, *, captured_as, detail_fn=None,
    cap=None, extra_strip=None)`.
  - `capture_contexts` now strips each context's AuthContext header names too.

- [ ] **Step 1: Write the failing test**

Append to `agent/tests/test_replay_capture.py`:

```python
def test_redact_query_creds_redacts_secrets_keeps_refs():
    u = "https://x.test/api/orders/5?access_token=SEKRET&id=5&ref=abc"
    out = crawl._redact_query_creds(u)
    assert "SEKRET" not in out
    assert "access_token=%3Credacted%3E" in out or "access_token=<redacted>" in out
    assert "id=5" in out and "ref=abc" in out          # object refs kept


def test_to_instance_strips_extra_auth_header():
    rec = {"url": "https://x.test/api/orders/8412", "method": "GET", "status": 200}
    detail = _detail(headers={"X-Tenant-Token": "T", "Accept": "application/json"})
    inst = crawl.to_instance(rec, captured_as="userA", detail_fn=detail,
                             extra_strip={"X-Tenant-Token"})
    assert "X-Tenant-Token" not in inst["headers"]
    assert inst["headers"]["Accept"] == "application/json"


def test_to_instance_redacts_query_cred_in_stored_url():
    rec = {"url": "https://x.test/api/orders/8412?sig=DEADBEEF", "method": "GET",
           "status": 200}
    inst = crawl.to_instance(rec, captured_as="userA")
    assert "DEADBEEF" not in inst["url"]
```

(`_detail` helper already exists in this test file from slice 1.)

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_replay_capture.py -k "redact or extra_auth" -v`
Expected: FAIL — `has no attribute '_redact_query_creds'`.

- [ ] **Step 3: Add the config constant**

In `agent/config.py`, in the SP3 §4.2 block after `MAX_REPLAY_INSTANCES`:

```python
REDACT_QUERY_KEYS = frozenset({"access_token", "id_token", "refresh_token", "sig",
                               "signature", "hmac", "apikey", "api_key", "auth",
                               "password", "passwd", "secret"})
```

- [ ] **Step 4: Implement in `agent/crawl.py`**

Extend the urllib import (currently `from urllib.parse import parse_qs, urlparse`):

```python
from urllib.parse import parse_qs, parse_qsl, urlencode, urlparse, urlunparse
```

Add `REDACT_QUERY_KEYS` to the config import, add `from amaterasu.agent import session as session_mod` to the imports.

Replace `_strip_identity_headers` with:

```python
def _strip_identity_headers(headers: dict, extra=None) -> dict:
    """Drop request headers carrying the capturing identity; they are re-injected
    from the chosen AuthContext at replay time (SP3 §4.2). `extra` = additional
    header NAMES to strip (e.g. an AuthContext's own bespoke auth header)."""
    deny = set(_IDENTITY_HEADERS) | {str(e).lower() for e in (extra or ())}
    return {k: v for k, v in (headers or {}).items() if str(k).lower() not in deny}


def _redact_query_creds(url: str) -> str:
    """Replace well-known auth query-param VALUES with <redacted> so secrets never
    land on disk. Object/share refs (id, ref, token) are kept for IDOR replay."""
    parsed = urlparse(url or "")
    if not parsed.query:
        return url
    changed = False
    pairs = []
    for k, v in parse_qsl(parsed.query, keep_blank_values=True):
        if v and k.lower() in REDACT_QUERY_KEYS:
            pairs.append((k, "<redacted>"))
            changed = True
        else:
            pairs.append((k, v))
    return urlunparse(parsed._replace(query=urlencode(pairs))) if changed else url
```

In `to_instance`, add `extra_strip=None` to the signature and use both fixes:

```python
def to_instance(rec: dict, *, captured_as: str, detail_fn=None,
                extra_strip=None) -> dict | None:
    ...
    resp_body = str(detail.get("resp_body", "") or "")
    return {
        "method": ep["method"].upper(),
        "url": _redact_query_creds(ep["url"]),
        "headers": _strip_identity_headers(detail.get("headers") or {}, extra_strip),
        ...  # remaining keys unchanged
    }
```

In `harvest_instances`, add `extra_strip=None` to the signature and pass it to `to_instance`:

```python
def harvest_instances(records, in_scope_fn, *, captured_as, detail_fn=None,
                      cap=None, extra_strip=None):
    ...
        inst = to_instance(rec, captured_as=captured_as, detail_fn=detail_fn,
                           extra_strip=extra_strip)
    ...
```

In `capture_contexts`, load each context's AuthContext and strip its header names:

```python
        driver_fn = driver_factory(ctx)
        detail_fn = detail_factory(ctx) if detail_factory else None
        ctx_obj = session_mod.load(apex_dir, ctx) or {}
        extra = list((ctx_obj.get("headers") or {}).keys())
        res = crawl_host(host, in_scope_fn=in_scope_fn, driver_fn=driver_fn,
                         max_depth=max_depth)
        instances = harvest_instances(res.get("records", []), in_scope_fn,
                                      captured_as=ctx, detail_fn=detail_fn,
                                      extra_strip=extra)
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_replay_capture.py -v`
Expected: all pass (slice-1 tests + 3 new).

- [ ] **Step 6: Commit**

```bash
git add agent/config.py agent/crawl.py agent/tests/test_replay_capture.py
git commit -m "feat(sp3): capture hardening — extra-strip auth headers + redact query creds"
```

---

### Task 2: Own-object control in `diff.classify`

**Files:**
- Modify: `agent/diff.py` (`_score` + `classify` gain `own_other_body`)
- Test: `agent/tests/test_diff.py` (append)

**Interfaces:**
- Consumes: `diff.body_similarity`, `config.BODY_SIM_THRESHOLD`.
- Produces:
  - `diff.classify(*, instance, baseline_body, cross=None, unauth=None,
    own_other_body=None) -> list[dict]` — `own_other_body` = the OTHER identity's
    OWN captured baseline at the same endpoint (or None). When the cross response
    looks like the replayer's own object (`body_similarity(cross, own_other) >=
    threshold`), the idor verdict is downgraded to `none`.
  - Each verdict gains `differs_from_own: bool | None`.

- [ ] **Step 1: Write the failing test**

Append to `agent/tests/test_diff.py`:

```python
def test_classify_own_object_control_kills_false_idor():
    # cross returns a 200 body that matches BOTH the owner baseline AND the OTHER
    # user's own object -> it's B seeing its own thing, not A's. Must be downgraded.
    inst = {"url": "https://x.test/api/orders/8412", "baseline_status": 200}
    owner_base = '{"id":8412,"owner":"alice","total":99,"note":"hello world"}'
    b_own = owner_base                                   # A and B objects look identical
    cross = {"status": 200, "body": b_own}
    out = diff.classify(instance=inst, baseline_body=owner_base, cross=cross,
                        own_other_body=b_own)
    idor = [v for v in out if v["vuln_class"] == "idor"]
    assert idor == [] or idor[0]["confidence"] == "none"  # not a real cross-access


def test_classify_strong_idor_survives_when_differs_from_own():
    # cross matches A's object AND differs from B's own object -> genuine IDOR.
    inst = {"url": "https://x.test/api/orders/8412", "baseline_status": 200}
    owner_base = '{"id":8412,"owner":"alice","total":99}'
    b_own = '{"id":5001,"owner":"bob","total":7}'         # B's own object is different
    cross = {"status": 200, "body": owner_base}
    out = diff.classify(instance=inst, baseline_body=owner_base, cross=cross,
                        own_other_body=b_own)
    idor = [v for v in out if v["vuln_class"] == "idor"]
    assert idor and idor[0]["confidence"] == "strong"
    assert idor[0]["differs_from_own"] is True
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_diff.py -k own -v`
Expected: FAIL — `classify() got an unexpected keyword argument 'own_other_body'`.

- [ ] **Step 3: Implement**

In `agent/diff.py`, update `_score` to accept and apply the control:

```python
def _score(instance, baseline_body, resp, toks, *, replay_as, vuln_class,
           own_other_body=None):
    status = int(resp.get("status", 0) or 0)
    body = str(resp.get("body", "") or "")
    sim = body_similarity(baseline_body, body)
    token_present = any(t in body for t in toks)
    ok = 200 <= status < 300 and status not in DENY_STATUS
    # own-object control (cross only): if the response looks like the replayer's OWN
    # object, it isn't cross-access. differs_from_own None = no baseline to compare.
    differs_from_own = None
    if replay_as == "cross" and own_other_body is not None:
        differs_from_own = body_similarity(body, own_other_body) < BODY_SIM_THRESHOLD
    if ok and sim >= BODY_SIM_THRESHOLD and token_present and differs_from_own is not False:
        conf = "strong"
    elif ok and (sim >= BODY_SIM_THRESHOLD or token_present) and differs_from_own is not False:
        conf = "weak"
    else:
        conf = "none"
    return {"vuln_class": vuln_class, "replay_as": replay_as, "confidence": conf,
            "replay_status": status, "body_sim": round(sim, 3),
            "owner_token_present": token_present, "differs_from_own": differs_from_own,
            "baseline_status": int(instance.get("baseline_status", 0) or 0),
            "why": _why(conf, replay_as, vuln_class, status, sim, token_present)}
```

Update `classify` to thread `own_other_body` into the cross scoring only:

```python
def classify(*, instance: dict, baseline_body: str, cross: dict | None = None,
             unauth: dict | None = None, own_other_body=None) -> list[dict]:
    toks = owner_tokens(instance)
    out: list[dict] = []
    for replay_as, resp, vuln_class in (("cross", cross, "idor"),
                                        ("unauth", unauth, "bac")):
        if not resp:
            continue
        oob = own_other_body if replay_as == "cross" else None
        v = _score(instance, baseline_body, resp, toks, replay_as=replay_as,
                   vuln_class=vuln_class, own_other_body=oob)
        if v["confidence"] != "none":
            out.append(v)
    return out
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_diff.py -v`
Expected: all pass (slice-2 diff tests still green + 2 new). Note: existing slice-2 tests pass `own_other_body=None` implicitly → `differs_from_own` is None → `is not False` is True → their strong/weak verdicts are unchanged.

- [ ] **Step 5: Commit**

```bash
git add agent/diff.py agent/tests/test_diff.py
git commit -m "feat(sp3): diff own-object control — kill different-owner false IDOR"
```

---

### Task 3: `replay.sweep`

**Files:**
- Modify: `agent/replay.py` (add `_read_baseline`, `_first_ref`, `_to_case`, `sweep`)
- Test: `agent/tests/test_sweep.py` (create)

**Interfaces:**
- Consumes: `crawl.load_instances` (slice 1), `session.load`, `replay.replay`
  (slice 2), `diff.classify` + `diff.owner_tokens` (slice 2/4a-T2),
  `config.NON_IDEMPOTENT_METHODS`, `config.MAX_REPLAY_INSTANCES`.
- Produces:
  - `replay.sweep(apex_dir, *, owner_ctx: str, other_ctx: str, scope_gate, send_fn,
    confirm=False, burst_fn=None, cap=None) -> list[dict]` — for each of owner_ctx's
    captured instances: replay as other_ctx (cross) + unauth, pair the other_ctx's
    own baseline (by endpoint_key) for the own-object control, classify → append a
    `replay_case` per verdict. If `burst_fn` given AND `confirm` AND the method is
    non-idempotent, add a race case when the burst signals. Fail-open per instance,
    capped. One direction (owner→other); call twice with contexts swapped for both.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_sweep.py`:

```python
from amaterasu.agent import crawl, replay, session as session_mod
from amaterasu.agent.scope_gate import ScopeGate

A = {"name": "userA", "cookies": {"sid": "A"}, "headers": {}, "origin_apex": "x.test"}
B = {"name": "userB", "cookies": {"sid": "B"}, "headers": {}, "origin_apex": "x.test"}
INST_A = {"method": "GET", "url": "https://x.test/api/orders/8412", "headers": {},
          "body": None, "endpoint_key": "GET /api/orders/:id ()", "captured_as": "userA",
          "baseline_status": 200, "baseline_body": '{"id":8412,"owner":"alice"}'}
INST_B = {**INST_A, "url": "https://x.test/api/orders/5001", "captured_as": "userB",
          "baseline_body": '{"id":5001,"owner":"bob"}'}


def _persist(tmp_path):
    session_mod.save(tmp_path, A)
    session_mod.save(tmp_path, B)
    crawl.persist_instances(tmp_path, "userA", [INST_A])
    crawl.persist_instances(tmp_path, "userB", [INST_B])


def _broken_access_send():
    # any authenticated request returns A's order 8412; unauth denied
    def send_fn(method, url, headers, body):
        if "Cookie" in headers:
            return {"status": 200, "headers": {}, "body": '{"id":8412,"owner":"alice"}'}
        return {"status": 403, "headers": {}, "body": "no"}
    return send_fn


def test_sweep_emits_strong_idor_case(tmp_path):
    _persist(tmp_path)
    cases = replay.sweep(tmp_path, owner_ctx="userA", other_ctx="userB",
                         scope_gate=ScopeGate(["x.test"]), send_fn=_broken_access_send())
    idor = [c for c in cases if c["vuln_class"] == "idor"]
    assert idor and idor[0]["type"] == "replay_case"
    assert idor[0]["confidence"] == "strong" and idor[0]["replay_as"] == "cross"
    assert idor[0]["url"].endswith("/orders/8412")


def test_sweep_own_object_control_no_false_idor(tmp_path):
    # send_fn returns the REPLAYER's own object (B's 5001), not A's -> not IDOR
    session_mod.save(tmp_path, A); session_mod.save(tmp_path, B)
    crawl.persist_instances(tmp_path, "userA", [INST_A])
    crawl.persist_instances(tmp_path, "userB", [INST_B])

    def send_fn(method, url, headers, body):
        if "Cookie" in headers:
            return {"status": 200, "headers": {}, "body": '{"id":5001,"owner":"bob"}'}
        return {"status": 403, "headers": {}, "body": "no"}
    cases = replay.sweep(tmp_path, owner_ctx="userA", other_ctx="userB",
                         scope_gate=ScopeGate(["x.test"]), send_fn=send_fn)
    assert [c for c in cases if c["vuln_class"] == "idor"] == []


def test_sweep_race_only_for_nonidempotent_with_burst(tmp_path):
    session_mod.save(tmp_path, A); session_mod.save(tmp_path, B)
    post = {**INST_A, "method": "POST", "url": "https://x.test/api/claim/8412",
            "endpoint_key": "POST /api/claim/:id ()"}
    crawl.persist_instances(tmp_path, "userA", [post])
    crawl.persist_instances(tmp_path, "userB", [])
    calls = []

    def burst_fn(instance):
        calls.append(instance["method"])
        return {"vuln_class": "race", "mode": "burst", "signal": True,
                "confidence": "strong", "why": "double-spend"}
    cases = replay.sweep(tmp_path, owner_ctx="userA", other_ctx="userB",
                         scope_gate=ScopeGate(["x.test"]), send_fn=_broken_access_send(),
                         confirm=True, burst_fn=burst_fn)
    assert calls == ["POST"]                                   # only the POST bursted
    assert any(c["vuln_class"] == "race" for c in cases)


def test_sweep_no_burst_without_confirm(tmp_path):
    session_mod.save(tmp_path, A); session_mod.save(tmp_path, B)
    post = {**INST_A, "method": "POST", "url": "https://x.test/api/claim/8412",
            "endpoint_key": "POST /api/claim/:id ()"}
    crawl.persist_instances(tmp_path, "userA", [post])
    crawl.persist_instances(tmp_path, "userB", [])
    called = []
    cases = replay.sweep(tmp_path, owner_ctx="userA", other_ctx="userB",
                         scope_gate=ScopeGate(["x.test"]), send_fn=_broken_access_send(),
                         confirm=False, burst_fn=lambda i: called.append(1))
    assert called == []                                        # confirm=False -> no burst
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_sweep.py -v`
Expected: FAIL — `has no attribute 'sweep'`.

- [ ] **Step 3: Implement**

Add to the top of `agent/replay.py` (imports): `from pathlib import Path` and
`from amaterasu.agent import crawl as crawl_mod, diff as diff_mod`. Append:

```python
# ── SP3 §4.6 replay sweep ─────────────────────────────────────────────────────

def _read_baseline(inst) -> str:
    if not inst:
        return ""
    if inst.get("baseline_body") is not None:
        return str(inst["baseline_body"])
    ref = inst.get("baseline_body_ref")
    if ref:
        try:
            return Path(ref).read_text(encoding="utf-8")
        except Exception:
            return ""
    return ""


def _first_ref(inst) -> str:
    return next(iter(sorted(diff_mod.owner_tokens(inst))), "")


def _to_case(inst, v) -> dict:
    return {"type": "replay_case", "vuln_class": v["vuln_class"], "method": inst["method"],
            "url": inst["url"], "ref": _first_ref(inst),
            "captured_as": inst.get("captured_as"), "replay_as": v["replay_as"],
            "baseline_status": v.get("baseline_status"), "replay_status": v.get("replay_status"),
            "body_sim": v.get("body_sim"), "owner_token_present": v.get("owner_token_present"),
            "confidence": v["confidence"],
            "evidence_refs": [inst["baseline_body_ref"]] if inst.get("baseline_body_ref") else [],
            "why": v.get("why", "")}


def sweep(apex_dir, *, owner_ctx: str, other_ctx: str, scope_gate, send_fn,
          confirm: bool = False, burst_fn=None, cap: int | None = None) -> list[dict]:
    """Deterministic replay sweep (one direction: owner_ctx -> other_ctx). For each
    of owner_ctx's captured instances, replay as other_ctx (cross) + unauth, use
    other_ctx's own captured baseline at the same endpoint as the own-object control,
    classify, and emit a replay_case per verdict. A non-idempotent method is bursted
    only when burst_fn is given AND confirm=True. Fail-open per instance; capped."""
    cap = MAX_REPLAY_INSTANCES if cap is None else cap
    owner_insts = crawl_mod.load_instances(apex_dir, owner_ctx)
    other_insts = crawl_mod.load_instances(apex_dir, other_ctx)
    other_idx = {i.get("endpoint_key"): i for i in other_insts}
    other_auth = session_mod.load(apex_dir, other_ctx)
    cases: list[dict] = []
    for inst in owner_insts[:cap]:
        try:
            baseline = _read_baseline(inst)
            cross = replay(inst, identity=other_auth, scope_gate=scope_gate,
                           send_fn=send_fn, confirm=confirm)
            unauth = replay(inst, identity=None, scope_gate=scope_gate, send_fn=send_fn)
            paired = other_idx.get(inst.get("endpoint_key"))
            own_other = _read_baseline(paired) if paired else None
            for v in diff_mod.classify(instance=inst, baseline_body=baseline,
                                       cross=cross, unauth=unauth,
                                       own_other_body=own_other):
                cases.append(_to_case(inst, v))
            if (burst_fn and confirm
                    and str(inst.get("method", "")).upper() in NON_IDEMPOTENT_METHODS):
                rv = burst_fn(inst)
                if rv and rv.get("signal"):
                    cases.append({"type": "replay_case", "vuln_class": "race",
                                  "method": inst["method"], "url": inst["url"],
                                  "ref": _first_ref(inst), "captured_as": inst.get("captured_as"),
                                  "replay_as": rv.get("mode", "burst"),
                                  "confidence": rv.get("confidence", "strong"),
                                  "evidence_refs": [], "why": rv.get("why", "")})
        except Exception as exc:  # fail-open: one bad instance never sinks the sweep
            print(f"sweep: instance {inst.get('url','?')} failed ({exc!r}); skipped")
    return cases
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_sweep.py -v`
Expected: 4 passed.

- [ ] **Step 5: Commit**

```bash
git add agent/replay.py agent/tests/test_sweep.py
git commit -m "feat(sp3): replay.sweep — dual-context cross/unauth + own-object control"
```

---

### Task 4: `replay.cases_to_surface` + full suite

**Files:**
- Modify: `agent/replay.py` (add `cases_to_surface`)
- Test: `agent/tests/test_sweep.py` (append)

**Interfaces:**
- Consumes: `replay.sweep` output (Task 3).
- Produces:
  - `replay.cases_to_surface(cases: list[dict], host: str) -> list[dict]` — map each
    `replay_case` to a blackboard surface item (keys matching `add_surface`'s dedup
    tuple `(url, param, vuln_class)` + `case`, `source:"replay"`, `auth_level:"authed"`,
    `confidence`, `impact_tier:1`, `rank_boost`, `method`, `why`).

- [ ] **Step 1: Write the failing test**

Append to `agent/tests/test_sweep.py`:

```python
def test_cases_to_surface_shape():
    cases = [{"type": "replay_case", "vuln_class": "idor", "method": "GET",
              "url": "https://x.test/api/orders/8412", "ref": "8412",
              "confidence": "strong", "why": "B saw A's order"}]
    items = replay.cases_to_surface(cases, "x.test")
    assert len(items) == 1
    it = items[0]
    assert it["url"] == "https://x.test/api/orders/8412"
    assert it["host"] == "x.test" and it["param"] == "8412"
    assert it["vuln_class"] == "idor" and it["case"] == "replay_case"
    assert it["source"] == "replay" and it["auth_level"] == "authed"
    assert it["impact_tier"] == 1 and it["rank_boost"] == 3   # strong -> top boost


def test_cases_to_surface_weak_lower_boost():
    cases = [{"type": "replay_case", "vuln_class": "bac", "method": "GET",
              "url": "https://x.test/a/1", "ref": "1", "confidence": "weak", "why": ""}]
    assert replay.cases_to_surface(cases, "x.test")[0]["rank_boost"] == 1
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_sweep.py -k cases_to_surface -v`
Expected: FAIL — `has no attribute 'cases_to_surface'`.

- [ ] **Step 3: Implement**

Append to `agent/replay.py`:

```python
def cases_to_surface(cases: list, host: str) -> list[dict]:
    """Map replay_case candidates to blackboard surface items (SP3 §4.6). auth_level
    'authed' + source 'replay' tag them so auth_hunt works them; strong -> top boost."""
    out: list[dict] = []
    for c in cases or []:
        strong = c.get("confidence") == "strong"
        out.append({"url": c.get("url", ""), "host": host,
                    "param": c.get("ref", "") or "",
                    "vuln_class": c.get("vuln_class", "idor"),
                    "method": c.get("method", "GET"), "case": "replay_case",
                    "source": "replay", "auth_level": "authed",
                    "confidence": c.get("confidence", "weak"), "impact_tier": 1,
                    "rank_boost": 3 if strong else 1, "why": c.get("why", "")})
    return out
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_sweep.py -v`
Expected: 6 passed.

- [ ] **Step 5: Run the full agent suite (no regressions)**

Run: `python3 -m pytest agent/tests`
Expected: all pass (slice-3 535 + the new capture/diff/sweep tests).

- [ ] **Step 6: Commit**

```bash
git add agent/replay.py agent/tests/test_sweep.py
git commit -m "feat(sp3): cases_to_surface — replay_case -> ranked authed surface items"
```

---

## Slice-4a Definition of Done

- `python3 -m pytest agent/tests/test_sweep.py agent/tests/test_diff.py agent/tests/test_replay_capture.py` — all pass.
- `python3 -m pytest agent/tests` — full agent suite green.
- Capture hygiene: AuthContext bespoke auth headers stripped (`extra_strip`), auth
  query creds redacted on the stored URL.
- `diff.classify` own-object control kills different-owner false IDOR; slice-2 tests
  (no `own_other_body`) unchanged.
- `replay.sweep`: dual-context cross+unauth per instance, own-object control paired
  by endpoint_key, race only for non-idempotent + `burst_fn` + `confirm`, fail-open.
- `replay.cases_to_surface`: replay_case → ranked `authed` surface items.
- **Deferred:** the real egress `send_fn` + MCP `replay`/`replay_race` tool + `idor-replay`
  skill → **slice 4b**; the `auth_hunt` orchestrator phase + `compute_auth_hunt_budget`
  + feedback edge + §4.9 unauth nav pass → **slice 4c**. Content-length delta signal
  still a documented non-goal (body_similarity is the proxy).

## Self-Review

- **Carry-forward coverage:** own-object control (slice-2 (a)) ✓ T2+T3; replay_matrix
  own-leg wasted request (slice-2 (b)) ✓ — sweep uses CAPTURED baselines, never a live
  own request; content-length (slice-2 (c)) — documented non-goal; race target-eligibility
  (slice-3 #2) ✓ T3 (non-idempotent + opt-in burst_fn); extra_strip + query-cred redaction
  (slice-1) ✓ T1. Thread/scaffold-dup minors (slice-3) deferred to 4b where the live burst
  is wired.
- **Placeholder scan:** none — full code + commands in every step.
- **Type consistency:** `replay_case` dict keys are produced by `_to_case`/sweep (T3) and
  consumed by `cases_to_surface` (T4); surface item keys match `blackboard.add_surface`'s
  dedup tuple `(url, param, vuln_class)`. `diff.classify`'s new `own_other_body` is optional
  and defaults None (slice-2 callers unaffected). `send_fn`/response `{status, headers, body}`
  shape is the slice-2 contract.
