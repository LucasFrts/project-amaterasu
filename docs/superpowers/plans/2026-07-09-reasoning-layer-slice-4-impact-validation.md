# Reasoning Layer Slice 4 — Impact-bet in Validation — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give the autonomous validate phase a deterministic own/cross/unauth authorization replay, driven by the theory's `impact_bet`, injected as evidence into the 7-Q LLM gate (which still owns the final promote).

**Architecture:** A new pure module `agent/impact_validation.py` exposes `impact_check(cand, *, theory, identities, scope_gate, send_fn) -> dict | None`. It builds a replay instance from an authz-class candidate, resolves owner/other identities, calls the existing `replay.replay_matrix` → `diff.classify`, and returns a compact verdict dict (or `None` to fall back to today's pure-LLM validate). The orchestrator wires it into both validate sites through a single extracted `_validate_candidate` helper, threading the verdict into `_validate_body(cand, impact=)`.

**Tech Stack:** Python 3, pytest. Reuses `agent/replay.py` (`replay_matrix`, `build_send_fn`), `agent/diff.py` (`classify`), `agent/session.py` (`load`, `list_sessions`). No new deps. No new LLM.

## Global Constraints

- **Import rooting:** package is `amaterasu`; import as `from amaterasu.agent import ...`. Tests run from INSIDE the repo: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests -q` (conftest.py roots imports; no PYTHONPATH).
- **Determinism boundary:** `impact_check` is 100% deterministic — ZERO new LLM calls. The LLM 7-Q gate is unchanged.
- **Three safety gates intact:** `replay()` already scope-gates url + `Host:` header (fail-closed); `confirm=False` ALWAYS (no destructive traffic from validation); the 7-Q gate still owns promote; `scope_audit` still runs on the promoted poc.
- **Fail-safe:** every `impact_check` path is wrapped try/except → returns `None` on any error. `None` → caller's validate path is byte-unchanged from today. Absent identities / absent egress / `--mock` all yield `None`.
- **Egress:** the replay `send_fn` MUST be the egress-proxy-backed transport (`replay_mod.build_send_fn()`) — the host runs no VPN; egress is the only IP cover.
- **Authz family (verbatim):** `_AUTHZ_CLASSES = {"idor", "bac", "broken-access-control", "access-control", "broken-object-level-authorization", "bola", "privilege-escalation"}`.

---

## Grounded reference (existing signatures — do not change)

```
# agent/replay.py
replay_matrix(instance: dict, *, owner_identity, other_identity, scope_gate,
              send_fn, confirm: bool = False) -> dict
    # -> {"own": <resp|None>, "cross": <resp|None>, "unauth": <resp>}
    # resp = send_fn result {status, headers, body} OR {"refused": <reason>, ...}
build_send_fn() -> send_fn                       # egress-proxied transport

# agent/diff.py
classify(*, instance: dict, baseline_body: str, cross: dict | None = None,
         unauth: dict | None = None, own_other_body=None) -> list[dict]
    # verdicts with confidence != "none", most-severe is caller's concern; [] if none.
    # each verdict dict has keys incl. "vuln_class", "confidence", "why".

# agent/session.py
load(apex_dir, name) -> dict | None              # one AuthContext dict
list_sessions(apex_dir) -> list[str]             # sorted context names

# agent/orchestrator.py (current)
_validate_body(cand: dict) -> str                # line 125
_auth_live_contexts(apex_dir, ctx_names) -> list[str]   # live context NAMES (line 1479)
# scope_gate object is `gate`; `gate.allows(url) -> bool`
```

---

## Task 1: `impact_validation` module — skip paths, instance + identity helpers

**Files:**
- Create: `agent/impact_validation.py`
- Test: `agent/tests/test_impact_validation.py`

**Interfaces:**
- Consumes: nothing from earlier tasks.
- Produces:
  - `_AUTHZ_CLASSES: set[str]` (verbatim from Global Constraints)
  - `_is_authz(vuln_class: str) -> bool`
  - `_build_instance(cand: dict, *, seed_url: str = "") -> dict | None` — `{method,url,headers,body}` or `None` when no url derivable
  - `_resolve_identities(cand: dict, identities: list[dict]) -> tuple[dict | None, dict | None]` — `(owner, other)`
  - `impact_check(cand, *, theory, identities, scope_gate, send_fn) -> dict | None` — in THIS task only the skip/`None` paths + fail-safe wrapper are implemented (the ran-path is Task 2).

- [ ] **Step 1: Write the failing tests**

Create `agent/tests/test_impact_validation.py`:

```python
from amaterasu.agent import impact_validation as iv


class _Gate:
    def allows(self, url):  # permissive scope gate for these unit tests
        return True


def _send_fn_unused(method, url, headers, body):  # must NOT be called on skip paths
    raise AssertionError("send_fn called on a skip path")


def test_is_authz_matches_family():
    assert iv._is_authz("IDOR") is True
    assert iv._is_authz("broken-access-control") is True
    assert iv._is_authz("xss") is False
    assert iv._is_authz("") is False


def test_build_instance_from_url():
    inst = iv._build_instance({"url": "https://h.t/api/acct/1", "method": "get"})
    assert inst == {"method": "GET", "url": "https://h.t/api/acct/1",
                    "headers": {}, "body": None}


def test_build_instance_falls_back_to_seed_url():
    inst = iv._build_instance({}, seed_url="https://h.t/x")
    assert inst["url"] == "https://h.t/x"


def test_build_instance_none_without_url():
    assert iv._build_instance({}, seed_url="") is None


def test_resolve_identities_positional():
    a, b = {"name": "alice"}, {"name": "bob"}
    owner, other = iv._resolve_identities({}, [a, b])
    assert owner is a and other is b


def test_resolve_identities_single_gives_none_other():
    a = {"name": "alice"}
    owner, other = iv._resolve_identities({}, [a])
    assert owner is a and other is None


def test_resolve_identities_honors_named_owner():
    a, b = {"name": "alice"}, {"name": "bob"}
    owner, other = iv._resolve_identities({"identity": "bob"}, [a, b])
    assert owner is b and other is a


def test_impact_check_none_on_non_authz():
    r = iv.impact_check({"vuln_class": "xss", "url": "https://h.t/x"},
                        theory=None, identities=[{"name": "a"}],
                        scope_gate=_Gate(), send_fn=_send_fn_unused)
    assert r is None


def test_impact_check_none_on_no_identities():
    r = iv.impact_check({"vuln_class": "idor", "url": "https://h.t/x"},
                        theory=None, identities=[],
                        scope_gate=_Gate(), send_fn=_send_fn_unused)
    assert r is None


def test_impact_check_none_on_no_url():
    r = iv.impact_check({"vuln_class": "idor"},
                        theory=None, identities=[{"name": "a"}],
                        scope_gate=_Gate(), send_fn=_send_fn_unused)
    assert r is None


def test_impact_check_none_on_internal_error():
    # identities not a list -> resolution raises -> fail-safe None
    r = iv.impact_check({"vuln_class": "idor", "url": "https://h.t/x"},
                        theory=None, identities=object(),
                        scope_gate=_Gate(), send_fn=_send_fn_unused)
    assert r is None
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_impact_validation.py -q`
Expected: FAIL — `ModuleNotFoundError: No module named 'amaterasu.agent.impact_validation'`.

- [ ] **Step 3: Write the minimal implementation**

Create `agent/impact_validation.py`:

```python
"""Slice 4: deterministic impact-bet validation.

Give the autonomous validate phase a deterministic own/cross/unauth authorization
replay for authz-class candidates. The theory PROPOSES impact (impact_bet); this
module CONFIRMS access via replay + diff.classify; the 7-Q LLM gate still OWNS the
final promote. Fully deterministic, fail-safe (never raises), egress-only transport.
"""
from __future__ import annotations

_AUTHZ_CLASSES = {
    "idor", "bac", "broken-access-control", "access-control",
    "broken-object-level-authorization", "bola", "privilege-escalation",
}


def _is_authz(vuln_class) -> bool:
    return str(vuln_class or "").strip().lower() in _AUTHZ_CLASSES


def _build_instance(cand: dict, *, seed_url: str = "") -> dict | None:
    url = str(cand.get("url") or cand.get("endpoint") or seed_url or "").strip()
    if not url:
        return None
    return {
        "method": str(cand.get("method", "GET")).upper(),
        "url": url,
        "headers": {},
        "body": cand.get("body"),
    }


def _resolve_identities(cand: dict, identities: list) -> tuple:
    ids = [c for c in (identities or []) if isinstance(c, dict)]
    if not ids:
        return None, None
    prefer = str(cand.get("identity") or cand.get("as_identity") or "").strip()
    owner = next((c for c in ids if str(c.get("name", "")) == prefer), None) if prefer else None
    if owner is None:
        owner = ids[0]
    other = next((c for c in ids if c is not owner), None)
    return owner, other


def impact_check(cand: dict, *, theory, identities, scope_gate, send_fn) -> dict | None:
    """Deterministic authz replay for an authz-class candidate. Returns a compact
    verdict dict when the check RAN (verdicts may be []), or None to fall back to
    the pure-LLM validate. Never raises."""
    try:
        if not _is_authz(cand.get("vuln_class")):
            return None
        owner, other = _resolve_identities(cand, identities)
        if owner is None:
            return None
        instance = _build_instance(cand, seed_url=str(cand.get("seed_url", "")))
        if instance is None:
            return None
        return _run(cand, instance, owner, other, theory, scope_gate, send_fn)
    except Exception:
        return None


def _run(cand, instance, owner, other, theory, scope_gate, send_fn) -> dict | None:
    # Implemented in Task 2.
    return None
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_impact_validation.py -q`
Expected: PASS (11 passed).

- [ ] **Step 5: Commit**

```bash
git add agent/impact_validation.py agent/tests/test_impact_validation.py
git commit -m "feat(impact): impact_validation module — skip paths + instance/identity helpers (slice-4 t1)"
```

---

## Task 2: `impact_check` ran-path — replay_matrix + diff.classify + shape

**Files:**
- Modify: `agent/impact_validation.py` (implement `_run`)
- Test: `agent/tests/test_impact_validation.py` (add ran-path cases)

**Interfaces:**
- Consumes: `impact_check` / `_run` scaffold + helpers from Task 1; `replay.replay_matrix`, `diff.classify` (existing).
- Produces: `_run(cand, instance, owner, other, theory, scope_gate, send_fn) -> dict` returning
  `{"ran": True, "verdicts": list, "top": dict|None, "identities_used": {"owner":str|None,"other":str|None}, "bet_claim": str, "refused": str|None}`.

- [ ] **Step 1: Write the failing tests**

Append to `agent/tests/test_impact_validation.py`:

```python
class _Theory:
    impact_bet = {"claim": "cross-user account read"}


def _body_send_fn(bodies):
    """bodies: dict method+url -> body string; identity chosen via a marker header.
    We key the returned body on the injected Cookie so own/cross/unauth differ."""
    calls = []

    def send(method, url, headers, body):
        calls.append((method, url, dict(headers or {})))
        cookie = (headers or {}).get("Cookie", "")
        return {"status": 200, "headers": {}, "body": bodies.get(cookie, "PUBLIC")}
    send.calls = calls
    return send


def _idty(name, cookie_val):
    return {"name": name, "cookies": {"sid": cookie_val}}


def test_run_flags_idor_when_cross_reads_owner_body():
    # owner cookie sid=own -> "SECRET"; cross cookie sid=oth -> also "SECRET" (leak)
    bodies = {"sid=own": "SECRET-OWNER-DATA", "sid=oth": "SECRET-OWNER-DATA"}
    send = _body_send_fn(bodies)
    r = iv.impact_check(
        {"vuln_class": "idor", "url": "https://h.t/api/acct/1"},
        theory=_Theory(), identities=[_idty("alice", "own"), _idty("bob", "oth")],
        scope_gate=_Gate(), send_fn=send)
    assert r["ran"] is True
    assert r["top"] is not None
    assert r["top"]["vuln_class"] == "idor"
    assert r["bet_claim"] == "cross-user account read"
    assert r["identities_used"] == {"owner": "alice", "other": "bob"}


def test_run_flags_bac_when_unauth_reads_owner_body_single_identity():
    # single identity -> other None -> own vs unauth; unauth returns same body -> bac
    bodies = {"sid=own": "SECRET", "": "SECRET"}  # unauth (no cookie) leaks
    send = _body_send_fn(bodies)
    r = iv.impact_check(
        {"vuln_class": "bac", "url": "https://h.t/api/acct/1"},
        theory=None, identities=[_idty("alice", "own")],
        scope_gate=_Gate(), send_fn=send)
    assert r["ran"] is True
    assert r["identities_used"] == {"owner": "alice", "other": None}
    assert r["top"] is not None and r["top"]["vuln_class"] == "bac"


def test_run_empty_verdicts_when_no_leak():
    # every identity gets a distinct body -> no cross/unauth match -> [] verdicts
    bodies = {"sid=own": "OWNER", "sid=oth": "OTHER", "": "PUBLIC"}
    send = _body_send_fn(bodies)
    r = iv.impact_check(
        {"vuln_class": "idor", "url": "https://h.t/api/acct/1"},
        theory=None, identities=[_idty("alice", "own"), _idty("bob", "oth")],
        scope_gate=_Gate(), send_fn=send)
    assert r["ran"] is True
    assert r["verdicts"] == []
    assert r["top"] is None


def test_run_no_destructive_traffic_on_non_idempotent():
    # POST candidate -> replay refuses (confirm=False) -> send_fn never called
    send = _body_send_fn({})
    r = iv.impact_check(
        {"vuln_class": "idor", "url": "https://h.t/api/acct/1", "method": "POST"},
        theory=None, identities=[_idty("alice", "own"), _idty("bob", "oth")],
        scope_gate=_Gate(), send_fn=send)
    assert r["ran"] is True
    assert r["verdicts"] == []          # no owner baseline body -> nothing to classify
    assert send.calls == []             # PROOF: zero mutating traffic sent
    assert r["refused"] is not None
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_impact_validation.py -q`
Expected: FAIL — the 4 new tests fail (`_run` returns `None`, so subscripting `r["ran"]` raises `TypeError`).

- [ ] **Step 3: Implement `_run`**

In `agent/impact_validation.py`, add the imports at the top (below the docstring) and replace the `_run` stub:

```python
from amaterasu.agent import replay as replay_mod, diff as diff_mod
```

```python
def _run(cand, instance, owner, other, theory, scope_gate, send_fn) -> dict:
    matrix = replay_mod.replay_matrix(
        instance, owner_identity=owner, other_identity=other,
        scope_gate=scope_gate, send_fn=send_fn, confirm=False)
    own = matrix.get("own")
    refused = None
    for slot in ("own", "cross", "unauth"):
        rec = matrix.get(slot)
        if isinstance(rec, dict) and rec.get("refused"):
            refused = str(rec.get("refused"))
            break
    verdicts = []
    if isinstance(own, dict) and not own.get("refused") and "body" in own:
        verdicts = diff_mod.classify(
            instance=instance, baseline_body=str(own.get("body", "")),
            cross=matrix.get("cross"), unauth=matrix.get("unauth"))
    bet_claim = ""
    if theory is not None:
        try:
            bet_claim = str((theory.impact_bet or {}).get("claim", ""))
        except Exception:
            bet_claim = ""
    return {
        "ran": True,
        "verdicts": verdicts,
        "top": verdicts[0] if verdicts else None,
        "identities_used": {"owner": (owner or {}).get("name"),
                            "other": (other or {}).get("name")},
        "bet_claim": bet_claim,
        "refused": refused,
    }
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_impact_validation.py -q`
Expected: PASS (15 passed).

- [ ] **Step 5: Run the module's siblings to confirm no regression in replay/diff**

Run: `python3 -m pytest agent/tests/test_replay.py agent/tests/test_diff.py agent/tests/test_impact_validation.py -q`
Expected: PASS (all).

- [ ] **Step 6: Commit**

```bash
git add agent/impact_validation.py agent/tests/test_impact_validation.py
git commit -m "feat(impact): impact_check ran-path — replay_matrix + diff.classify + verdict shape (slice-4 t2)"
```

---

## Task 3: `_validate_body(cand, impact=)` — deterministic evidence block

**Files:**
- Modify: `agent/orchestrator.py` (`_validate_body`, line 125)
- Test: `agent/tests/test_validate_body_impact.py` (new)

**Interfaces:**
- Consumes: the `impact_check` return shape from Task 2.
- Produces: `_validate_body(cand: dict, impact: dict | None = None) -> str` — appends a deterministic evidence block when `impact` is a dict; byte-identical to today when `impact` is `None`.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_validate_body_impact.py`:

```python
from amaterasu.agent.orchestrator import _validate_body


def test_validate_body_no_impact_is_unchanged():
    cand = {"vuln_class": "idor", "url": "https://h.t/x"}
    out = _validate_body(cand)
    assert "DETERMINISTIC REPLAY" not in out
    assert "7-Question Gate" in out


def test_validate_body_injects_positive_verdict():
    cand = {"vuln_class": "idor", "url": "https://h.t/x"}
    impact = {"ran": True,
              "verdicts": [{"vuln_class": "idor", "confidence": "high",
                            "why": "cross==owner body"}],
              "top": {"vuln_class": "idor", "confidence": "high",
                      "why": "cross==owner body"},
              "identities_used": {"owner": "alice", "other": "bob"},
              "bet_claim": "cross-user read", "refused": None}
    out = _validate_body(cand, impact=impact)
    assert "DETERMINISTIC REPLAY" in out
    assert "idor" in out and "high" in out
    assert "owner=alice" in out and "cross=bob" in out
    assert "cross-user read" in out
    assert "REJECT" in out  # instruction that a null diff is grounds to reject


def test_validate_body_injects_empty_verdict_as_reject_signal():
    cand = {"vuln_class": "idor", "url": "https://h.t/x"}
    impact = {"ran": True, "verdicts": [], "top": None,
              "identities_used": {"owner": "alice", "other": "bob"},
              "bet_claim": "cross-user read", "refused": None}
    out = _validate_body(cand, impact=impact)
    assert "DETERMINISTIC REPLAY" in out
    assert "no unauthorized access observed" in out.lower()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_validate_body_impact.py -q`
Expected: FAIL — `_validate_body() got an unexpected keyword argument 'impact'`.

- [ ] **Step 3: Implement the kwarg + block**

Replace `_validate_body` (orchestrator.py:125) with:

```python
def _validate_body(cand: dict, impact: dict | None = None) -> str:
    base = (f"Validate this candidate against the 7-Question Gate: {cand}. "
            "Re-test flaky signals. Return JSON "
            '{"confirmed": bool, "severity": str, "poc": str}.')
    if not isinstance(impact, dict):
        return base
    ids = impact.get("identities_used") or {}
    top = impact.get("top")
    if top:
        verdict_line = (f"verdict: {top.get('vuln_class')} "
                        f"confidence={top.get('confidence')} — {top.get('why')}")
    else:
        verdict_line = "verdict: no unauthorized access observed (own/cross/unauth diff empty)"
    block = (
        "\nDETERMINISTIC REPLAY (authorization diff — ground truth, not a guess):\n"
        f"  identities: owner={ids.get('owner')}, cross={ids.get('other')}\n"
        f"  {verdict_line}\n"
        f"  theory impact_bet: {impact.get('bet_claim','')}\n"
        "Confirm ONLY if this deterministic evidence supports it; an empty/null diff "
        "is grounds to REJECT the claim.")
    return base + block
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_validate_body_impact.py -q`
Expected: PASS (3 passed).

- [ ] **Step 5: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_validate_body_impact.py
git commit -m "feat(impact): _validate_body(impact=) deterministic evidence block (slice-4 t3)"
```

---

## Task 4: Wire `impact_check` into the validate phase (both sites)

**Files:**
- Modify: `agent/orchestrator.py` — add `impact_validation` import; load per-host identities + egress `replay_send_fn`; extract `_validate_candidate`; call it at both validate sites (was `:871` and `:931`); emit an `impact_check` event.
- Test: `agent/tests/test_validate_impact_wiring.py` (new)

**Interfaces:**
- Consumes: `impact_validation.impact_check` (Task 2), `_validate_body(cand, impact=)` (Task 3), `session_mod.load`/`list_sessions`, `replay_mod.build_send_fn`, existing `run_agent`, `scope_audit`, `gate`, `sd.confirm`, `elog.emit`.
- Produces: `_validate_candidate(cand, *, sub, parent, in_scope, gate, provider, pick, think, elog, sd, strategist, identities, replay_send_fn) -> bool` (True when promoted); a per-host `identities` list of AuthContext dicts (each carrying `"name"`) + `replay_send_fn`.

> **Note on how to implement the extraction:** open `agent/orchestrator.py` and read the two current validate blocks (main loop at ~871, forced-consult re-hunt at ~931). Move the shared sequence — `impact_check` → `_validate_body` → `run_agent("validate", ...)` → `scope_audit` → `sd.confirm` + finding emit — into `_validate_candidate`, then replace BOTH blocks with a call to it. Preserve the existing `elog` parent linkage (`rid` at the main site, the local decision parent at the re-hunt site) by passing it as `parent`.

- [ ] **Step 1: Write the failing wiring test**

Create `agent/tests/test_validate_impact_wiring.py`:

```python
from amaterasu.agent import orchestrator


class _Gate:
    def allows(self, url):
        return True


class _SD:
    def __init__(self):
        self.confirmed = []

    def confirm(self, f):
        self.confirmed.append(f)


class _Elog:
    def __init__(self):
        self.events = []

    def emit(self, kind, **kw):
        self.events.append((kind, kw))
        return f"id-{len(self.events)}"


def _run_agent_stub(captured):
    def run_agent(role, body, in_scope, *, provider, model, thinking):
        captured["body"] = body
        return {"data": {"confirmed": True, "severity": "high", "poc": "GET /acct/2"}}
    return run_agent


def test_validate_candidate_injects_impact_and_promotes(monkeypatch):
    captured = {}
    monkeypatch.setattr(orchestrator, "run_agent", _run_agent_stub(captured))
    monkeypatch.setattr(orchestrator, "scope_audit", lambda *a, **k: False)  # nothing out of scope
    # deterministic impact verdict
    monkeypatch.setattr(orchestrator.impact_validation, "impact_check",
                        lambda cand, **kw: {"ran": True,
                                            "verdicts": [{"vuln_class": "idor",
                                                          "confidence": "high", "why": "leak"}],
                                            "top": {"vuln_class": "idor",
                                                    "confidence": "high", "why": "leak"},
                                            "identities_used": {"owner": "a", "other": "b"},
                                            "bet_claim": "x", "refused": None})
    sd, elog = _SD(), _Elog()
    promoted = orchestrator._validate_candidate(
        {"vuln_class": "idor", "url": "https://h.t/acct/1", "poc": "GET /acct/2"},
        sub={"host": "h.t"}, parent="rid", in_scope=lambda u: True, gate=_Gate(),
        provider=object(), pick=lambda p: "m", think=lambda p: False,
        elog=elog, sd=sd, strategist=None, identities=[{"name": "a"}, {"name": "b"}],
        replay_send_fn=lambda *a, **k: {"status": 200, "body": ""})
    assert promoted is True
    assert "DETERMINISTIC REPLAY" in captured["body"]           # impact reached the gate
    assert sd.confirmed and sd.confirmed[0]["vuln_class"] == "idor"
    assert any(k == "impact_check" for k, _ in elog.events)     # telemetry emitted


def test_validate_candidate_pure_llm_fallback_when_impact_none(monkeypatch):
    captured = {}
    monkeypatch.setattr(orchestrator, "run_agent", _run_agent_stub(captured))
    monkeypatch.setattr(orchestrator, "scope_audit", lambda *a, **k: False)
    monkeypatch.setattr(orchestrator.impact_validation, "impact_check",
                        lambda cand, **kw: None)
    sd, elog = _SD(), _Elog()
    promoted = orchestrator._validate_candidate(
        {"vuln_class": "xss", "url": "https://h.t/x", "poc": "p"},
        sub={"host": "h.t"}, parent="rid", in_scope=lambda u: True, gate=_Gate(),
        provider=object(), pick=lambda p: "m", think=lambda p: False,
        elog=elog, sd=sd, strategist=None, identities=[], replay_send_fn=None)
    assert promoted is True
    assert "DETERMINISTIC REPLAY" not in captured["body"]       # byte-unchanged prompt
    assert not any(k == "impact_check" for k, _ in elog.events)  # no replay event


def test_validate_candidate_scope_audit_blocks_promote(monkeypatch):
    monkeypatch.setattr(orchestrator, "run_agent", _run_agent_stub({}))
    monkeypatch.setattr(orchestrator, "scope_audit", lambda *a, **k: True)  # out of scope
    monkeypatch.setattr(orchestrator.impact_validation, "impact_check", lambda cand, **kw: None)
    sd, elog = _SD(), _Elog()
    promoted = orchestrator._validate_candidate(
        {"vuln_class": "idor", "url": "https://h.t/x", "poc": "p"},
        sub={"host": "h.t"}, parent="rid", in_scope=lambda u: True, gate=_Gate(),
        provider=object(), pick=lambda p: "m", think=lambda p: False,
        elog=elog, sd=sd, strategist=None, identities=[], replay_send_fn=None)
    assert promoted is False
    assert sd.confirmed == []
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_validate_impact_wiring.py -q`
Expected: FAIL — `module 'amaterasu.agent.orchestrator' has no attribute '_validate_candidate'` (and no `impact_validation` attribute).

- [ ] **Step 3: Add the import + `_validate_candidate` helper**

In `agent/orchestrator.py`, add to the existing imports:

```python
from amaterasu.agent import impact_validation
```

Add the helper near `_validate_body` (module scope):

```python
def _validate_candidate(cand, *, sub, parent, in_scope, gate, provider, pick,
                        think, elog, sd, strategist, identities, replay_send_fn) -> bool:
    """Run the deterministic impact check (authz-class only), inject its verdict as
    evidence into the 7-Q gate, and promote on a confirmed + in-scope result. Returns
    True when the candidate was promoted. The 7-Q gate still owns the final decision;
    impact_check is deterministic evidence only, and None → pure-LLM validate."""
    theory = getattr(strategist, "current_theory", None) if strategist else None
    impact = None
    if replay_send_fn is not None and identities:
        impact = impact_validation.impact_check(
            cand, theory=theory, identities=identities,
            scope_gate=gate, send_fn=replay_send_fn)
        if impact is not None:
            elog.emit("impact_check", host=sub["host"], phase="validate", parent=parent,
                      detail={"vuln_class": cand.get("vuln_class"),
                              "verdict": (impact.get("top") or {}).get("vuln_class"),
                              "confidence": (impact.get("top") or {}).get("confidence"),
                              "identities": impact.get("identities_used"),
                              "refused": impact.get("refused")})
    vres = run_agent("validate", _validate_body(cand, impact=impact), in_scope,
                     provider=provider, model=pick("validate"), thinking=think("validate"))
    vdata = vres["data"] if isinstance(vres["data"], dict) else {}
    vdecision = elog.emit("decision", host=sub["host"], phase="validate", parent=parent,
                          detail={"action": "validate",
                                  "confirmed": vdata.get("confirmed", False)})
    touched_out = scope_audit(str(cand.get("poc", "")) + " " + str(vdata.get("poc", "")), gate)
    if vdata.get("confirmed") and not touched_out:
        sd.confirm({"vuln_class": cand.get("vuln_class"),
                    "severity": vdata.get("severity", "unknown"),
                    "poc": vdata.get("poc") or cand.get("poc"),
                    "evidence": ""})
        elog.emit("finding", host=sub["host"], phase="validate", parent=vdecision,
                  detail={"vuln_class": cand.get("vuln_class"), "confirmed": True,
                          "severity": vdata.get("severity", "unknown")})
        return True
    return False
```

- [ ] **Step 4: Run the new wiring test (helper in isolation)**

Run: `python3 -m pytest agent/tests/test_validate_impact_wiring.py -q`
Expected: PASS (3 passed).

- [ ] **Step 5: Replace BOTH validate sites in `run()` to call the helper**

Load identities + `replay_send_fn` once per host, BEFORE the hunt loop over that host's candidates. Find where the host's `sub`/`sd`/`gate` are in scope (same block that later reaches the validate sites) and add:

```python
        # Slice 4: identities + egress replay transport for deterministic impact validation.
        _iv_names = session_mod.list_sessions(apex.dir)
        _iv_ids = []
        for _n in _iv_names:
            _c = session_mod.load(apex.dir, _n)
            if isinstance(_c, dict):
                _c.setdefault("name", _n)
                _iv_ids.append(_c)
        _iv_send_fn = replay_mod.build_send_fn() if _iv_ids else None
```

Then replace the main-loop validate block (currently orchestrator.py:871–886, from `_set_phase("validate")` through the `elif _is_impact(...)` boundary — keep the `elif` safety-net branch that follows) with:

```python
                if "validate" not in phases:
                    continue
                _set_phase("validate")
                promoted = _validate_candidate(
                    cand, sub=sub, parent=rid, in_scope=in_scope, gate=gate,
                    provider=provider, pick=pick, think=think, elog=elog, sd=sd,
                    strategist=strategist, identities=_iv_ids, replay_send_fn=_iv_send_fn)
                if not promoted and _is_impact(cand.get("vuln_class")):
                    # Safety net: an impact-class candidate the validator rejected earns
                    # one forced senior consult before we discard it.  (unchanged below)
                    synth = {...}   # LEAVE the existing forced-consult body exactly as-is
```

And replace the forced-consult re-hunt validate block (currently orchestrator.py:931–947, the inner `vr = run_agent("validate", _validate_body(rc) ...)` through its finding emit) with:

```python
                                rc["evidence_source"] = g["evidence_source"]
                                sd.add_candidate(rc)
                                _validate_candidate(
                                    rc, sub=sub, parent=None, in_scope=in_scope, gate=gate,
                                    provider=provider, pick=pick, think=think, elog=elog,
                                    sd=sd, strategist=strategist, identities=_iv_ids,
                                    replay_send_fn=_iv_send_fn)
```

> The helper reproduces the exact confirm/scope_audit/emit sequence both sites used, so behavior is preserved for non-authz candidates (impact_check → None → identical prompt). `_set_phase("validate")` stays at the main site; the re-hunt site never set it (unchanged).

- [ ] **Step 6: Run the full agent suite**

Run: `python3 -m pytest agent/tests -q`
Expected: PASS (all — 801 baseline + new tests; zero regressions). If any prior validate-path test asserted exact `_validate_body(cand)` output, update it to the `impact=None` form (byte-identical) — do NOT weaken the assertion.

- [ ] **Step 7: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_validate_impact_wiring.py
git commit -m "feat(impact): wire impact_check into validate — both sites via _validate_candidate (slice-4 t4)"
```

---

## Task 5: `--mock` / offline safety proof + full-suite gate

**Files:**
- Test: `agent/tests/test_impact_mock_offline.py` (new)

**Interfaces:**
- Consumes: the full wiring from Task 4.

- [ ] **Step 1: Write the offline-safety test**

Create `agent/tests/test_impact_mock_offline.py`:

```python
from amaterasu.agent import impact_validation as iv


def test_impact_check_none_without_send_fn_style_inputs():
    # Mirrors the --mock / no-egress path: identities present but transport unusable.
    # A send_fn that raises must be swallowed -> None (fail-safe), never a crash.
    def boom(*a, **k):
        raise RuntimeError("no egress in mock")
    r = iv.impact_check(
        {"vuln_class": "idor", "url": "https://h.t/x"},
        theory=None, identities=[{"name": "a"}],
        scope_gate=type("G", (), {"allows": lambda self, u: True})(),
        send_fn=boom)
    assert r is None


def test_impact_check_none_when_scope_gate_denies_everything():
    # Fail-closed scope gate -> replay refuses own -> no baseline -> ran with [] verdicts,
    # but NEVER a promote signal on its own.
    r = iv.impact_check(
        {"vuln_class": "idor", "url": "https://evil.example/x"},
        theory=None, identities=[{"name": "a", "cookies": {"s": "1"}}],
        scope_gate=type("G", (), {"allows": lambda self, u: False})(),
        send_fn=lambda *a, **k: {"status": 200, "body": "x"})
    assert r["ran"] is True
    assert r["verdicts"] == []
    assert r["refused"] == "out-of-scope"
```

- [ ] **Step 2: Run test to verify it passes** (feature already implemented in Tasks 1–4)

Run: `python3 -m pytest agent/tests/test_impact_mock_offline.py -q`
Expected: PASS (2 passed). If the first test FAILS, the fail-safe wrapper in `impact_check` is not catching `send_fn` exceptions — fix `_run`/`impact_check` so the try/except in `impact_check` covers the replay call (it already wraps `_run`).

- [ ] **Step 3: Run the actual `--mock` pipeline smoke to prove offline wiring**

Run (from the PARENT dir — the import root):
```bash
cd /home/lucas/projects/bug-bounty && python3 -m amaterasu.agent.orchestrator example.com --scope amaterasu/agent/tests/fixtures --mock --phases recon,hunt,validate 2>&1 | tail -5
```
Expected: completes with no traceback; validate runs pure-LLM (no identities/egress under `--mock` → `impact_check` short-circuits to `None`). (If the fixtures path differs, use any `--mock` invocation already used by the repo's smoke docs; the point is: `--mock` must not touch the network or crash.)

- [ ] **Step 4: Full offline suite**

Run: `python3 -m pytest agent/tests arsenal/tests rag/tests plugin/tests -q`
Expected: PASS (all).

- [ ] **Step 5: Commit**

```bash
git add agent/tests/test_impact_mock_offline.py
git commit -m "test(impact): --mock/offline fail-safe + fail-closed scope proof (slice-4 t5)"
```

---

## Self-Review

**Spec coverage:**
- §3 module `impact_check` (run/skip, instance, identities, replay, classify, shape) → Tasks 1 + 2. ✅
- §3.1 skip family / authz set → Task 1 (`_AUTHZ_CLASSES`, `_is_authz`). ✅
- §3.2 build instance / resolve identities / replay / classify / shape → Tasks 1 + 2. ✅
- §4.1 de-duplicate the two validate sites into `_validate_candidate` → Task 4. ✅
- §4.2 `_validate_body(cand, impact=)` evidence block → Task 3. ✅
- §4.3 identity source (`session_mod.load`/`list_sessions`) + egress `build_send_fn` → Task 4 Step 5. ✅
- §5 safety: scope gate (Task 5 fail-closed test), `confirm=False`/no destructive (Task 2 non-idempotent test), 7-Q owns promote (Task 4 gate still decides), fail-safe (Task 1 error test + Task 5 raise test). ✅
- §6 testing incl. `--mock` offline → Task 5. ✅
- §2 determinism boundary (zero new LLM) — no `run_agent`/provider call anywhere in `impact_validation.py`. ✅

**Placeholder scan:** none — every step carries runnable code/commands. The Task 4 Step 5 `synth = {...}` marker explicitly says LEAVE the existing body as-is (it is pre-existing code, not new content to author).

**Type consistency:** `impact_check(cand, *, theory, identities, scope_gate, send_fn)` identical across Tasks 1/2/4/5. `_validate_body(cand, impact=None)` identical Tasks 3/4. `_validate_candidate(...)` kwargs identical between its definition (Task 4 Step 3) and both call sites (Task 4 Step 5). Return `{"ran","verdicts","top","identities_used","bet_claim","refused"}` produced in Task 2, consumed in Tasks 3/4. ✅

**Scope check:** single subsystem (validate-phase impact check); one plan. Co-pilot path + slice-3b re-distill dedup explicitly out of scope (spec §8). ✅
