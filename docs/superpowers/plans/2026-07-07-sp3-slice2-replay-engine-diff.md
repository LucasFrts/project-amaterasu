# SP3 Slice 2 — Replay engine + 3-way diff — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deterministically replay one captured object-scoped request under a chosen identity (owner / other / unauth) through an injected egress transport, and score the responses into an IDOR/BAC verdict — the single-request core of SP3.

**Architecture:** Two new pure modules. `agent/replay.py` reconstructs a captured instance (from slice 1), injects the chosen `AuthContext`'s identity headers, enforces the scope + destructive gates, sends via an injected `send_fn`, and captures the full response. `agent/diff.py` scores the owner-baseline / cross / unauth responses into deterministic verdicts. No LLM, no live network — the transport is an injected seam wired in slice 4. Race primitives (slice 3), the sweep + `cases_to_surface` + `auth_hunt` wiring (slice 4) are out of scope here.

**Tech Stack:** Python 3, pytest. No new dependencies. Reuses `agent/session.py` (`header_args`), `agent/scope_gate.py` (`ScopeGate.allows`), the slice-1 instance dicts, and `agent/config.py`.

## Global Constraints

- **Package rooting:** imports are `amaterasu.agent.*`. Tests run **from inside the repo** (`cd amaterasu && python3 -m pytest agent/tests/...`); `conftest.py` roots imports — no `PYTHONPATH`.
- **Determinism + injectable seams:** all network I/O is behind an injected `send_fn(method, url, headers, body) -> {status, headers, body}`. No `httpx`/`requests`/socket in these modules. `--mock` and tests use fakes.
- **Gate placement:** `replay.py` owns the *pure-logic* gates — scope (`ScopeGate.allows` on the URL and on any `Host:` header) and destructive (non-idempotent method needs `confirm=True`). **Egress enforcement (routing through the proxy, refusing a real target with no egress) is a property of the injected `send_fn` and is wired in slice 4** — do NOT implement network/egress here.
- **Identity model:** an identity is an `AuthContext` dict (slice-1 `session.py` shape: `{name, cookies, headers, origin_apex}`) or `None` for unauth. Identity headers come from `session.header_args(ctx)` — never hand-rolled.
- **Instance shape (slice-1 `crawl.to_instance` output):** `{method, url, headers, body, endpoint_key, captured_as, baseline_status, baseline_len, baseline_body}` (loaded rows have `baseline_body_ref` instead of `baseline_body`; the diff takes the baseline body as an explicit argument, so it is agnostic to which).
- **Constants, not env:** new tunables go in `agent/config.py` near the SP3 §4.2 block.
- **Spec:** `docs/superpowers/specs/2026-07-07-sp3-stateful-replay-harness-design.md` §4.3 (matrix + diff) and §5 (safety).

---

### Task 1: Diff primitives + config constants

**Files:**
- Modify: `agent/config.py` (append after the SP3 §4.2 `MAX_REPLAY_INSTANCES` line)
- Create: `agent/diff.py`
- Test: `agent/tests/test_diff.py` (create)

**Interfaces:**
- Consumes: `config.BODY_SIM_THRESHOLD` (Task 1).
- Produces:
  - `config.BODY_SIM_THRESHOLD: float`, `config.DENY_STATUS: frozenset[int]`,
    `config.NON_IDEMPOTENT_METHODS: frozenset[str]`.
  - `diff.body_similarity(a: str, b: str) -> float` — Jaccard token similarity 0..1;
    JSON-canonicalizes both sides first so key order is irrelevant.
  - `diff.owner_tokens(instance: dict) -> set[str]` — concrete owner-identifying
    values from the captured request (real id path segments + query ref values).

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_diff.py`:

```python
from amaterasu.agent import diff


def test_body_similarity_identical_json_key_order_independent():
    a = '{"id": 5, "owner": "A"}'
    b = '{"owner": "A", "id": 5}'
    assert diff.body_similarity(a, b) == 1.0


def test_body_similarity_disjoint_is_low():
    assert diff.body_similarity('{"a":1}', '{"zzz":9}') < 0.34


def test_body_similarity_both_empty_is_one():
    assert diff.body_similarity("", "") == 1.0


def test_body_similarity_one_empty_is_zero():
    assert diff.body_similarity("", '{"a":1}') == 0.0


def test_owner_tokens_from_path_id_and_query_ref():
    inst = {"url": "https://x.test/api/orders/8412?order_id=77"}
    toks = diff.owner_tokens(inst)
    assert "8412" in toks and "77" in toks
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_diff.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'amaterasu.agent.diff'`.

- [ ] **Step 3: Add config constants**

In `agent/config.py`, immediately after the `MAX_REPLAY_INSTANCES = 40 ...` line:

```python
# ── SP3 §4.3 replay + diff ───────────────────────────────────────────────────
BODY_SIM_THRESHOLD = 0.85       # Jaccard cutoff for "response body matches baseline"
DENY_STATUS = frozenset({401, 403, 404})   # a proper access denial
NON_IDEMPOTENT_METHODS = frozenset({"POST", "PUT", "DELETE", "PATCH"})
```

- [ ] **Step 4: Create `agent/diff.py` with the primitives**

```python
"""SP3 §4.3 deterministic replay diff: score owner-baseline / cross / unauth
responses into IDOR/BAC verdicts. Pure + offline — no LLM, no network."""
from __future__ import annotations

import json as _json
import re
from urllib.parse import parse_qs, urlparse

from amaterasu.agent.config import BODY_SIM_THRESHOLD, DENY_STATUS

_TOKEN = re.compile(r"[A-Za-z0-9_]+")


def _canon(s: str) -> str:
    """JSON-canonicalize (sorted keys) so body_similarity ignores key order;
    non-JSON passes through unchanged."""
    try:
        return _json.dumps(_json.loads(s), sort_keys=True)
    except Exception:
        return s or ""


def _tokens(text: str) -> set:
    return set(_TOKEN.findall(text or ""))


def body_similarity(a: str, b: str) -> float:
    """Jaccard token similarity 0..1 over JSON-canonicalized bodies."""
    ta, tb = _tokens(_canon(a)), _tokens(_canon(b))
    if not ta and not tb:
        return 1.0
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


def _idish(seg: str) -> bool:
    return seg.isdigit() or (len(seg) >= 8 and seg.replace("-", "").isalnum())


def owner_tokens(instance: dict) -> set:
    """Concrete owner-identifying values from the captured request: real id path
    segments (the ones that templated to :id) + query ref VALUES. Used to prove a
    cross/unauth response actually leaked THIS owner's object (not a generic page)."""
    parsed = urlparse(str(instance.get("url", "") or ""))
    toks: set = set()
    for seg in (parsed.path or "").split("/"):
        if seg and _idish(seg):
            toks.add(seg)
    for vals in parse_qs(parsed.query).values():
        for v in vals:
            if v:
                toks.add(v)
    return {t for t in toks if len(t) >= 2}
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_diff.py -v`
Expected: 5 passed.

- [ ] **Step 6: Commit**

```bash
git add agent/config.py agent/diff.py agent/tests/test_diff.py
git commit -m "feat(sp3): diff primitives (body_similarity, owner_tokens) + replay config"
```

---

### Task 2: Diff verdict (`classify`)

**Files:**
- Modify: `agent/diff.py` (add `_score`, `_why`, `classify`)
- Test: `agent/tests/test_diff.py` (append)

**Interfaces:**
- Consumes: `diff.body_similarity`, `diff.owner_tokens` (Task 1),
  `config.BODY_SIM_THRESHOLD`, `config.DENY_STATUS`.
- Produces:
  - `diff.classify(*, instance: dict, baseline_body: str, cross: dict | None = None,
    unauth: dict | None = None) -> list[dict]` — 0..2 candidate verdicts. `cross`
    and `unauth` are response records `{status, body}` (or None if not run). Each
    verdict: `{vuln_class, replay_as, confidence, replay_status, body_sim,
    owner_token_present, baseline_status, why}`. Verdicts with `confidence=="none"`
    are omitted.

- [ ] **Step 1: Write the failing test**

Append to `agent/tests/test_diff.py`:

```python
def _inst():
    return {"url": "https://x.test/api/orders/8412", "baseline_status": 200}


BASE = '{"id": 8412, "owner": "alice", "total": 99}'


def test_classify_strong_idor_cross_sees_owner_object():
    cross = {"status": 200, "body": BASE}          # B got A's object verbatim
    out = diff.classify(instance=_inst(), baseline_body=BASE, cross=cross)
    assert len(out) == 1
    v = out[0]
    assert v["vuln_class"] == "idor" and v["replay_as"] == "cross"
    assert v["confidence"] == "strong" and v["owner_token_present"] is True


def test_classify_none_when_cross_denied():
    cross = {"status": 403, "body": "forbidden"}
    assert diff.classify(instance=_inst(), baseline_body=BASE, cross=cross) == []


def test_classify_weak_when_owner_token_absent():
    # 200 + high body-sim but the owner's id is NOT in the body -> could be a
    # generic page everyone sees; downgrade to weak, don't cry IDOR. (Baseline is
    # long enough that dropping one token keeps sim >= threshold — that is the point:
    # near-identical body, missing owner token => weak, not strong.)
    base = ('{"id":8412,"owner":"alice","total":99,"city":"paris",'
            '"status":"open","note":"hello world foo bar"}')
    generic = base.replace("8412", "0")            # same page shape, owner id absent
    cross = {"status": 200, "body": generic}
    inst = {"url": "https://x.test/api/orders/8412", "baseline_status": 200}
    out = diff.classify(instance=inst, baseline_body=base, cross=cross)
    assert len(out) == 1 and out[0]["confidence"] == "weak"
    assert out[0]["owner_token_present"] is False


def test_classify_unauth_bac():
    unauth = {"status": 200, "body": BASE}
    out = diff.classify(instance=_inst(), baseline_body=BASE, unauth=unauth)
    assert len(out) == 1
    assert out[0]["vuln_class"] == "bac" and out[0]["replay_as"] == "unauth"
    assert out[0]["confidence"] == "strong"


def test_classify_both_cross_and_unauth():
    resp = {"status": 200, "body": BASE}
    out = diff.classify(instance=_inst(), baseline_body=BASE, cross=resp, unauth=resp)
    assert {v["vuln_class"] for v in out} == {"idor", "bac"}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_diff.py -k classify -v`
Expected: FAIL — `has no attribute 'classify'`.

- [ ] **Step 3: Implement**

Append to `agent/diff.py`:

```python
def _why(conf, replay_as, vuln_class, status, sim, token):
    if conf == "none":
        return f"{replay_as} properly denied (status {status})"
    who = "an unauthenticated request" if replay_as == "unauth" else "the other account"
    tok = "owner-unique token present" if token else "owner token NOT present"
    return (f"{who} got status {status}, body sim {sim:.2f} vs owner baseline, "
            f"{tok} -> {vuln_class} ({conf})")


def _score(instance, baseline_body, resp, toks, *, replay_as, vuln_class):
    status = int(resp.get("status", 0) or 0)
    body = str(resp.get("body", "") or "")
    sim = body_similarity(baseline_body, body)
    token_present = any(t in body for t in toks)
    ok = 200 <= status < 300 and status not in DENY_STATUS
    if ok and sim >= BODY_SIM_THRESHOLD and token_present:
        conf = "strong"
    elif ok and (sim >= BODY_SIM_THRESHOLD or token_present):
        conf = "weak"
    else:
        conf = "none"
    return {"vuln_class": vuln_class, "replay_as": replay_as, "confidence": conf,
            "replay_status": status, "body_sim": round(sim, 3),
            "owner_token_present": token_present,
            "baseline_status": int(instance.get("baseline_status", 0) or 0),
            "why": _why(conf, replay_as, vuln_class, status, sim, token_present)}


def classify(*, instance: dict, baseline_body: str, cross: dict | None = None,
             unauth: dict | None = None) -> list[dict]:
    """Deterministic 3-way IDOR/BAC verdicts for one captured instance. baseline_body
    = the owner's own response body. cross/unauth = response records {status, body}
    (None = not run). Returns candidate verdicts (confidence != none), most-severe
    first is the caller's concern."""
    toks = owner_tokens(instance)
    out: list[dict] = []
    for replay_as, resp, vuln_class in (("cross", cross, "idor"),
                                        ("unauth", unauth, "bac")):
        if not resp:
            continue
        v = _score(instance, baseline_body, resp, toks,
                   replay_as=replay_as, vuln_class=vuln_class)
        if v["confidence"] != "none":
            out.append(v)
    return out
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_diff.py -v`
Expected: all passed (10 total).

- [ ] **Step 5: Commit**

```bash
git add agent/diff.py agent/tests/test_diff.py
git commit -m "feat(sp3): diff.classify — deterministic 3-way IDOR/BAC verdict"
```

---

### Task 3: Replay one request (`replay`)

**Files:**
- Create: `agent/replay.py`
- Test: `agent/tests/test_replay.py` (create)

**Interfaces:**
- Consumes: `session.header_args` (existing), `scope_gate.ScopeGate.allows`
  (existing), `config.NON_IDEMPOTENT_METHODS` (Task 1).
- Produces:
  - `replay.replay(instance: dict, *, identity, scope_gate, send_fn,
    confirm: bool = False) -> dict` — reconstruct + inject identity + gates + send +
    capture. Returns the response record `dict` (from `send_fn`), or a
    `{"refused": <reason>, ...}` dict when a gate blocks it.
  - `replay._inject_identity(headers: dict, identity) -> dict` (helper).

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_replay.py`:

```python
from amaterasu.agent import replay
from amaterasu.agent.scope_gate import ScopeGate

CTX_B = {"name": "userB", "cookies": {"sid": "B"}, "headers": {},
         "origin_apex": "x.test"}
INST = {"method": "GET", "url": "https://x.test/api/orders/8412",
        "headers": {"Accept": "application/json"}, "body": None}


def _recorder():
    seen = {}

    def send_fn(method, url, headers, body):
        seen.update(method=method, url=url, headers=headers, body=body)
        return {"status": 200, "headers": {}, "body": "ok"}
    return send_fn, seen


def test_replay_injects_identity_cookie():
    send_fn, seen = _recorder()
    replay.replay(INST, identity=CTX_B, scope_gate=ScopeGate(["x.test"]),
                  send_fn=send_fn)
    assert seen["headers"].get("Cookie") == "sid=B"
    assert seen["headers"].get("Accept") == "application/json"   # neutral kept


def test_replay_unauth_has_no_cookie():
    send_fn, seen = _recorder()
    replay.replay(INST, identity=None, scope_gate=ScopeGate(["x.test"]),
                  send_fn=send_fn)
    assert "Cookie" not in seen["headers"]


def test_replay_refuses_out_of_scope_url():
    send_fn, seen = _recorder()
    inst = {**INST, "url": "https://evil.test/x"}
    out = replay.replay(inst, identity=None, scope_gate=ScopeGate(["x.test"]),
                        send_fn=send_fn)
    assert out.get("refused") == "out-of-scope"
    assert seen == {}                                    # never sent


def test_replay_refuses_destructive_without_confirm():
    send_fn, seen = _recorder()
    inst = {**INST, "method": "DELETE"}
    out = replay.replay(inst, identity=CTX_B, scope_gate=ScopeGate(["x.test"]),
                        send_fn=send_fn)
    assert out.get("refused") == "destructive-needs-confirm"
    assert seen == {}


def test_replay_destructive_with_confirm_sends():
    send_fn, seen = _recorder()
    inst = {**INST, "method": "POST"}
    replay.replay(inst, identity=CTX_B, scope_gate=ScopeGate(["x.test"]),
                  send_fn=send_fn, confirm=True)
    assert seen["method"] == "POST"


def test_replay_refuses_out_of_scope_host_header():
    send_fn, seen = _recorder()
    inst = {**INST, "headers": {"Host": "evil.test"}}
    out = replay.replay(inst, identity=None, scope_gate=ScopeGate(["x.test"]),
                        send_fn=send_fn)
    assert out.get("refused") == "out-of-scope-host-header"
    assert seen == {}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_replay.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'amaterasu.agent.replay'`.

- [ ] **Step 3: Implement `agent/replay.py`**

```python
"""SP3 §4.3 deterministic replay engine: reconstruct a captured object-scoped
request (slice 1), inject a chosen identity's headers, enforce the scope +
destructive gates, and send it through an injected egress transport. Pure logic +
an injected send_fn seam — no network here (egress is the send_fn's job, wired in
slice 4)."""
from __future__ import annotations

from amaterasu.agent import session as session_mod
from amaterasu.agent.config import NON_IDEMPOTENT_METHODS


def _inject_identity(headers: dict, identity) -> dict:
    """Neutral captured headers + the chosen identity's headers (Cookie + auth
    headers via session.header_args). identity None = unauth (nothing added)."""
    out = dict(headers or {})
    if identity:
        for line in session_mod.header_args(identity):
            key, _, val = line.partition(":")
            out[key.strip()] = val.strip()
    return out


def replay(instance: dict, *, identity, scope_gate, send_fn,
           confirm: bool = False) -> dict:
    """Replay one captured request as `identity` (an AuthContext dict, or None for
    unauth). Gates: the URL and any reconstructed Host: header must be in scope;
    a non-idempotent method needs confirm=True. Returns the send_fn response record,
    or {"refused": <reason>, ...} when a gate blocks it. send_fn(method, url,
    headers, body) -> {status, headers, body} is the injected egress transport."""
    method = str(instance.get("method", "GET")).upper()
    url = str(instance.get("url", "") or "")
    if not scope_gate.allows(url):
        return {"refused": "out-of-scope", "url": url}
    if method in NON_IDEMPOTENT_METHODS and not confirm:
        return {"refused": "destructive-needs-confirm", "method": method}
    headers = _inject_identity(instance.get("headers"), identity)
    host_hdr = next((v for k, v in headers.items() if k.lower() == "host"), None)
    if host_hdr and not scope_gate.allows(host_hdr):
        return {"refused": "out-of-scope-host-header", "host": host_hdr}
    return dict(send_fn(method, url, headers, instance.get("body")) or {})
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_replay.py -v`
Expected: 6 passed.

- [ ] **Step 5: Commit**

```bash
git add agent/replay.py agent/tests/test_replay.py
git commit -m "feat(sp3): replay one request — identity inject + scope/destructive gates"
```

---

### Task 4: 3-way matrix + end-to-end verdict (`replay_matrix`)

**Files:**
- Modify: `agent/replay.py` (add `replay_matrix`)
- Test: `agent/tests/test_replay.py` (append)

**Interfaces:**
- Consumes: `replay.replay` (Task 3), `diff.classify` (Task 2).
- Produces:
  - `replay.replay_matrix(instance: dict, *, owner_identity, other_identity,
    scope_gate, send_fn, confirm: bool = False) -> dict` — runs the 3 replays and
    returns `{"own": <resp|None>, "cross": <resp|None>, "unauth": <resp>}`. A None
    identity slot yields `None` for that key (unauth always runs).

- [ ] **Step 1: Write the failing test**

Append to `agent/tests/test_replay.py`:

```python
from amaterasu.agent import diff

CTX_A = {"name": "userA", "cookies": {"sid": "A"}, "headers": {},
         "origin_apex": "x.test"}
OWNER_BODY = '{"id": 8412, "owner": "alice"}'


def _idor_send_fn():
    # broken access control: any authenticated request returns A's object;
    # unauthenticated is denied.
    def send_fn(method, url, headers, body):
        if "Cookie" in headers:
            return {"status": 200, "headers": {}, "body": OWNER_BODY}
        return {"status": 403, "headers": {}, "body": "forbidden"}
    return send_fn


def test_replay_matrix_runs_three_identities():
    calls = []

    def send_fn(method, url, headers, body):
        calls.append(headers.get("Cookie"))
        return {"status": 200, "headers": {}, "body": "b"}
    m = replay.replay_matrix(INST, owner_identity=CTX_A, other_identity=CTX_B,
                             scope_gate=ScopeGate(["x.test"]), send_fn=send_fn)
    assert set(m) == {"own", "cross", "unauth"}
    assert sorted(c for c in calls if c) == ["sid=A", "sid=B"]  # own+cross authed
    assert calls.count(None) == 1                               # unauth ran once


def test_matrix_to_classify_flags_strong_idor():
    m = replay.replay_matrix(INST, owner_identity=CTX_A, other_identity=CTX_B,
                             scope_gate=ScopeGate(["x.test"]),
                             send_fn=_idor_send_fn())
    verdicts = diff.classify(instance=INST, baseline_body=OWNER_BODY,
                             cross=m["cross"], unauth=m["unauth"])
    classes = {v["vuln_class"]: v for v in verdicts}
    assert classes["idor"]["confidence"] == "strong"   # B saw A's object
    assert "bac" not in classes                         # unauth was denied
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_replay.py -k matrix -v`
Expected: FAIL — `has no attribute 'replay_matrix'`.

- [ ] **Step 3: Implement**

Append to `agent/replay.py`:

```python
def replay_matrix(instance: dict, *, owner_identity, other_identity, scope_gate,
                  send_fn, confirm: bool = False) -> dict:
    """3-way replay of one instance (SP3 §4.3): own (owner_identity), cross
    (other_identity), unauth (None). A None identity slot yields None for that key;
    unauth always runs. Feed the result to diff.classify with the owner baseline."""
    def _r(idc):
        return replay(instance, identity=idc, scope_gate=scope_gate,
                      send_fn=send_fn, confirm=confirm)
    return {
        "own": _r(owner_identity) if owner_identity else None,
        "cross": _r(other_identity) if other_identity else None,
        "unauth": _r(None),
    }
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_replay.py -v`
Expected: 8 passed.

- [ ] **Step 5: Run the full agent suite (no regressions)**

Run: `python3 -m pytest agent/tests`
Expected: all pass (slice-1 506 + the new diff/replay tests).

- [ ] **Step 6: Commit**

```bash
git add agent/replay.py agent/tests/test_replay.py
git commit -m "feat(sp3): replay_matrix — 3-way own/cross/unauth replay"
```

---

## Slice-2 Definition of Done

- `python3 -m pytest agent/tests/test_diff.py agent/tests/test_replay.py` — 18 passed.
- `python3 -m pytest agent/tests` — full agent suite green.
- `agent/diff.py`: `body_similarity`, `owner_tokens`, `classify` (3-way verdict).
- `agent/replay.py`: `replay` (identity inject + scope + Host-header + destructive
  gates), `replay_matrix` (own/cross/unauth).
- A matrix→classify integration test proves a strong IDOR verdict from an
  injected broken-access-control transport, and no BAC when unauth is denied.
- **Deferred to slice 4 (unchanged):** the egress-routed real `send_fn` (through
  `browser.BROWSER_PROXY_URL`), the sweep over all captured instances,
  `cases_to_surface`, and the `auth_hunt` wiring. **Deferred to slice 3:** race
  primitives.

## Self-Review

- **Spec coverage (§4.3, §5):** reconstruct + inject identity ✓ (T3), scope gate on
  URL + Host header ✓ (T3), destructive-needs-confirm ✓ (T3), 3-way matrix
  own/cross/unauth ✓ (T4), deterministic status+body-sim+owner-token scoring →
  strong/weak/none ✓ (T2), the "generic page everyone sees" false-positive control
  via `owner_token_present` ✓ (T2 weak test). The "differs from replayer's OWN
  object" control (§4.3) needs the replayer's own captured instance (a pairing the
  slice-4 sweep provides) — noted, not built here; `owner_token_present` is the
  slice-2 false-positive guard. Egress enforcement is explicitly a slice-4 send_fn
  property per Global Constraints.
- **Placeholder scan:** none — every step has full code + exact commands.
- **Type consistency:** response record shape `{status, headers, body}` is consistent
  across `send_fn` (T3), `replay` return (T3), `replay_matrix` values (T4), and
  `diff.classify`'s `cross`/`unauth` args (T2). `instance` dict keys match slice-1
  `to_instance` output. `diff.classify` takes `baseline_body` explicitly so it works
  for both inline (`baseline_body`) and loaded (`baseline_body_ref`) instances.
