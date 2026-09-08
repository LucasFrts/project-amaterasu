# S1 Flow Capture Engine Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Record a business-logic flow (cart → coupon → checkout, payout, refund) as an ordered, value-carrying, replayable ledger that S2 can later mutate.

**Architecture:** amaterasu launches its existing hardened Chrome (egress-proxied, WebRTC off, CDP port open — `agent/browser.py:111` `chrome_launch_argv`, already built). browser-use runs as a subprocess sidecar attached to that same Chrome over CDP and acts as the hands, driven by DeepSeek over its OpenAI-compatible API, DOM-only. A new deterministic recorder listens to the same Chrome's CDP network events and writes the ordered ledger. The recorder is independent of the driver: if browser-use fails, the Chrome and the recorder still stand and the operator finishes the flow by hand.

**Tech Stack:** Python 3.11+, pytest, the existing amaterasu agent package, browser-use in its own venv (subprocess boundary — never imported into amaterasu's venv), DeepSeek via `https://api.deepseek.com`.

**Spec:** `docs/superpowers/specs/2026-09-08-s1-flow-capture-engine-design.md`
(program context: `docs/superpowers/specs/2026-09-07-business-logic-hunting-program.md`)

## Global Constraints

- **Package rooting.** Every module imports as `amaterasu.<sub>`. Run pytest from INSIDE the repo (`python3 -m pytest agent/tests`); `conftest.py` roots imports. Never add a `PYTHONPATH` prefix, never hardcode an absolute path in code.
- **S1 records; it never attacks.** No replay, no mutation, no payload. Any step that sends attack traffic belongs to S2 and is out of scope here.
- **Deterministic core.** `flow_recorder.py`, `flow_prompts.py` and the label/persist logic contain no LLM call, no network call, no clock dependence. The only LLM in S1 lives inside the browser-use subprocess. Every live seam (the CDP backend, the subprocess runner, the clock) is injected so the suite runs with no browser and no network.
- **browser-use is never imported into amaterasu's venv.** It is reached only as a subprocess. An `import browser_use` anywhere in `agent/` is a defect.
- **Caps are enforced by our wrapper, not trusted to browser-use.** The wrapper counts the steps it observes and stops the process at the ceiling.
- **A capped or stalled flow KEEPS what it recorded.** Truncation is a normal outcome, never an error that discards the ledger.
- **Credentials are scrubbed; object ids and bodies are kept.** Reuse `crawl._strip_identity_headers` and `crawl._redact_query_creds` verbatim — they already distinguish a credential from an object ref (`crawl._looks_secret`).
- **Out-of-scope steps are TAGGED, never dropped.** The ledger must be complete to be auditable; filtering happens at hunt time.
- **The three safety layers are untouched:** pre-dispatch scope gate, ROE prefix, post-PoC scope audit.
- **Config values, exact:** `FLOW_MAX_STEPS = 40`, `FLOW_MAX_COST_USD = 0.50`, `FLOW_STEP_TIMEOUT_S = 120`, `FLOW_CDP_PORT = 9333`, `FLOW_MODEL = DS_PRO`.
- **Commit per task, explicit staging.** Stage only the files the task names — never `git add -A`. This repo carries pre-existing untracked directories and unrelated modified files (`agent/triage.py`, `agent/tests/test_triage.py`, `agent/tests/test_config_ollama.py`) that must never enter a commit. Verify with `git status --short` and `git diff --cached --name-only` before committing.
- **Never background a test run**, and never report a result you did not watch appear. Never start two pytest invocations at once — they collide on shared filesystem state in this repo and produce spurious failures.

---

### Task 1: `flow_recorder.py` — the ordered ledger

The pure core. No Chrome, no subprocess, no driver. Nothing calls this yet.

**Files:**
- Create: `agent/flow_recorder.py`
- Modify: `agent/config.py` (append the flow constants near the browser config)
- Test: `agent/tests/test_flow_recorder.py`

**Interfaces:**
- Consumes (existing, read them before writing): `agent/crawl.py` — `to_endpoint(rec) -> dict | None`, `_strip_identity_headers(headers, extra=None) -> dict`, `_redact_query_creds(url) -> str`; `agent/endpoint_matrix.py` — `is_sensitive(path) -> bool`.
- The `backend` argument satisfies the existing `BrowserBackend`/`TrafficSource` protocol in `agent/browser_backend.py`: `observe_network(since=None) -> list[dict]` returning rows shaped `{reqid, method, url, status}`, and `get_request(ref) -> dict` returning `{url, headers, ...}`.
- Produces, for Tasks 2-5:
  - `capture_ordered(backend, *, in_scope_fn, since=None, extra_strip=None) -> list[dict]`
  - `label_flow(steps: list[dict]) -> list[dict]`
  - `persist_flow(apex_dir, name: str, steps: list[dict], *, meta: dict) -> Path`
  - `load_flow(apex_dir, name: str) -> dict`
  - `flow_dir(apex_dir, name: str) -> Path`

- [ ] **Step 1: Write the failing tests**

Create `agent/tests/test_flow_recorder.py`:

```python
import json

from amaterasu.agent import flow_recorder as fr


class _Backend:
    """Fake CDP traffic source. `rows` are the ordered network rows; `details` maps
    reqid -> the full request/response detail the recorder asks for."""
    def __init__(self, rows, details=None):
        self.rows = rows
        self.details = details or {}
        self.observed = []

    def observe_network(self, since=None):
        self.observed.append(since)
        return list(self.rows)

    def get_request(self, ref):
        return dict(self.details.get(ref, {}))


def _row(reqid, method, url, status=200):
    return {"reqid": reqid, "method": method, "url": url, "status": status}


def test_order_is_preserved_and_nothing_is_deduped():
    """The same endpoint hit three times is three steps. crawl's observe_once dedups
    by endpoint key and drops order — that produces a surface, not a flow."""
    rows = [_row("1", "POST", "https://shop.test/cart"),
            _row("2", "POST", "https://shop.test/cart"),
            _row("3", "POST", "https://shop.test/cart")]
    steps = fr.capture_ordered(_Backend(rows), in_scope_fn=lambda u: True)
    assert [s["seq"] for s in steps] == [0, 1, 2]
    assert len(steps) == 3
    assert all(s["url"] == "https://shop.test/cart" for s in steps)


def test_values_and_bodies_are_kept():
    rows = [_row("1", "POST", "https://shop.test/checkout")]
    details = {"1": {"headers": {"content-type": "application/json"},
                     "body": '{"qty": 1, "price": 100}',
                     "resp_body": '{"total": 100}'}}
    steps = fr.capture_ordered(_Backend(rows, details), in_scope_fn=lambda u: True)
    assert steps[0]["body"] == '{"qty": 1, "price": 100}'
    assert steps[0]["resp_body"] == '{"total": 100}'


def test_identity_headers_stripped_and_query_creds_redacted():
    rows = [_row("1", "GET",
                 "https://shop.test/orders?id=42&access_token=" + "A" * 44)]
    details = {"1": {"headers": {"Cookie": "session=abc", "Accept": "application/json"},
                     "body": None, "resp_body": ""}}
    steps = fr.capture_ordered(_Backend(rows, details), in_scope_fn=lambda u: True)
    hdrs = {k.lower() for k in steps[0]["headers"]}
    assert "cookie" not in hdrs
    assert "accept" in hdrs
    assert "A" * 44 not in steps[0]["url"]      # credential redacted
    assert "id=42" in steps[0]["url"]           # object ref kept


def test_out_of_scope_steps_are_tagged_not_dropped():
    rows = [_row("1", "GET", "https://shop.test/a"),
            _row("2", "GET", "https://tracker.evil/b")]
    steps = fr.capture_ordered(_Backend(rows),
                               in_scope_fn=lambda u: "shop.test" in u)
    assert len(steps) == 2, "an out-of-scope step must stay in the ledger"
    assert steps[0]["in_scope"] is True
    assert steps[1]["in_scope"] is False


def test_a_failing_detail_lookup_does_not_sink_the_capture():
    class _Boom(_Backend):
        def get_request(self, ref):
            raise RuntimeError("cdp gone")
    steps = fr.capture_ordered(_Boom([_row("1", "GET", "https://shop.test/a")]),
                               in_scope_fn=lambda u: True)
    assert len(steps) == 1
    assert steps[0]["headers"] == {} and steps[0]["body"] is None


def test_label_flow_assigns_step_types():
    steps = [{"seq": 0, "method": "GET", "url": "https://shop.test/products"},
             {"seq": 1, "method": "GET", "url": "https://shop.test/orders/42"},
             {"seq": 2, "method": "POST", "url": "https://shop.test/cart"},
             {"seq": 3, "method": "POST", "url": "https://shop.test/login"},
             {"seq": 4, "method": "POST", "url": "https://shop.test/payment/charge"}]
    out = fr.label_flow(steps)
    types = [s["step_type"] for s in out]
    assert types[0] == "read"
    assert types[1] == "read-object"
    assert types[2] == "state-change"
    assert types[3] == "auth"
    assert types[4] == "sensitive"
    assert out[4]["sensitive"] is True


def test_label_flow_never_overwrites_an_operator_label():
    steps = [{"seq": 0, "method": "GET", "url": "https://shop.test/x",
              "step_type": "sensitive", "operator_set": True}]
    assert fr.label_flow(steps)[0]["step_type"] == "sensitive"


def test_same_url_different_bodies_get_distinct_body_files(tmp_path):
    """crawl.persist_instances keys body files by a hash of endpoint_key, so repeated
    calls to one endpoint overwrite each other. In an ordered flow that is the NORMAL
    case — POST /cart three times with three payloads — so S1 keys by seq."""
    steps = [{"seq": 0, "method": "POST", "url": "https://shop.test/cart",
              "headers": {}, "body": '{"item": 1}', "resp_body": "ok-1",
              "resp_status": 200, "in_scope": True, "ts": 1},
             {"seq": 1, "method": "POST", "url": "https://shop.test/cart",
              "headers": {}, "body": '{"item": 2}', "resp_body": "ok-2",
              "resp_status": 200, "in_scope": True, "ts": 2}]
    fr.persist_flow(tmp_path, "checkout", steps, meta={"task": "buy something"})
    loaded = fr.load_flow(tmp_path, "checkout")
    bodies = [s["body"] for s in loaded["steps"]]
    assert bodies == ['{"item": 1}', '{"item": 2}'], "body files collided"
    resp = [s["resp_body"] for s in loaded["steps"]]
    assert resp == ["ok-1", "ok-2"]


def test_persist_and_load_round_trip_including_meta(tmp_path):
    steps = [{"seq": 0, "method": "GET", "url": "https://shop.test/a", "headers": {},
              "body": None, "resp_body": "hi", "resp_status": 200,
              "in_scope": True, "ts": 1}]
    meta = {"task": "browse", "driver": "browser-use", "model": "deepseek-v4-pro",
            "status": "completed", "cost_usd": 0.01,
            "caps": {"max_steps": 40, "max_cost_usd": 0.5}}
    fr.persist_flow(tmp_path, "browse", steps, meta=meta)
    loaded = fr.load_flow(tmp_path, "browse")
    assert loaded["name"] == "browse"
    assert loaded["task"] == "browse" or loaded["meta"]["task"] == "browse"
    assert loaded["status"] == "completed"
    assert loaded["steps"][0]["url"] == "https://shop.test/a"
    assert len(loaded["steps"]) == 1


def test_a_truncated_flow_is_still_persisted(tmp_path):
    """A cap-reached flow keeps what it recorded — truncation is a normal outcome."""
    steps = [{"seq": 0, "method": "GET", "url": "https://shop.test/a", "headers": {},
              "body": None, "resp_body": "", "resp_status": 200,
              "in_scope": True, "ts": 1}]
    fr.persist_flow(tmp_path, "partial", steps,
                    meta={"status": "cap_reached", "task": "t"})
    assert fr.load_flow(tmp_path, "partial")["status"] == "cap_reached"


def test_load_missing_flow_returns_none(tmp_path):
    assert fr.load_flow(tmp_path, "nope") is None


def test_steps_jsonl_is_one_json_object_per_line(tmp_path):
    steps = [{"seq": i, "method": "GET", "url": f"https://shop.test/{i}",
              "headers": {}, "body": None, "resp_body": "", "resp_status": 200,
              "in_scope": True, "ts": i} for i in range(3)]
    fr.persist_flow(tmp_path, "f", steps, meta={"task": "t"})
    lines = (fr.flow_dir(tmp_path, "f") / "steps.jsonl").read_text().splitlines()
    assert len(lines) == 3
    assert all(json.loads(ln)["seq"] == i for i, ln in enumerate(lines))
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_flow_recorder.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'amaterasu.agent.flow_recorder'`

- [ ] **Step 3: Add the config constants**

Append to `agent/config.py`, after the browser/crawl constants block:

```python
# --- S1 flow capture (2026-09-08 spec) ---------------------------------------
# A recorded flow is an ordered, value-carrying ledger of one business flow
# (cart -> coupon -> checkout). browser-use spends an LLM call per step, so every
# flow is bounded twice: by steps and by dollars. Exceeding either STOPS the flow
# and keeps what was recorded — a truncated flow is still a flow.
FLOW_MAX_STEPS = 40           # driver steps per flow
FLOW_MAX_COST_USD = 0.50      # hard spend ceiling per flow
FLOW_STEP_TIMEOUT_S = 120     # a single driver step that exceeds this is a stall
FLOW_CDP_PORT = 9333          # CDP port our Chrome opens for the sidecar
FLOW_MODEL = DS_PRO           # DeepSeek drives browser-use, DOM-only (no vision)
```

- [ ] **Step 4: Write `agent/flow_recorder.py`**

```python
"""Ordered flow capture (S1 design, 2026-09-08).

A business-logic flaw lives in a SEQUENCE — cart, coupon, checkout — not in an
endpoint. `crawl.harvest_endpoints`/`observe_once` dedup by endpoint key and drop
order and values, which answers "which endpoints exist"; this module answers "what
happened, in what order, with what values".

Pure and deterministic: no LLM, no network, no clock. The backend (a CDP traffic
source) is injected, so the whole module is testable without a browser.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

from amaterasu.agent.crawl import (_redact_query_creds, _strip_identity_headers,
                                   to_endpoint)
from amaterasu.agent.endpoint_matrix import is_sensitive

_STATE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_AUTH_TOKENS = ("/login", "/signin", "/session", "/logout", "/oauth", "/token",
                "/register", "/signup", "/password", "/mfa", "/2fa")


def flow_dir(apex_dir, name: str) -> Path:
    return Path(apex_dir) / "flows" / str(name)


def capture_ordered(backend, *, in_scope_fn, since=None, extra_strip=None) -> list[dict]:
    """Drain the backend's network events IN ORDER, with NO dedup and values kept.

    Credentials are scrubbed from headers and query strings; genuine object ids and
    request/response bodies are KEPT, because they are the flow's substance.
    An out-of-scope step is TAGGED `in_scope=False`, never dropped — the ledger must
    be complete to be auditable, and the hunt filters at its own boundary.
    Fail-open per step: a detail lookup that raises yields an empty header/body for
    that step rather than losing it.
    """
    steps: list[dict] = []
    for seq, row in enumerate(backend.observe_network(since=since) or []):
        url = str((row or {}).get("url", "") or "")
        if not url:
            continue
        try:
            detail = backend.get_request(row.get("reqid")) or {}
        except Exception:
            detail = {}
        steps.append({
            "seq": seq,
            "ts": row.get("ts") or seq,
            "method": str(row.get("method", "GET") or "GET").upper(),
            "url": _redact_query_creds(url),
            "headers": _strip_identity_headers(detail.get("headers") or {}, extra_strip),
            "body": detail.get("body"),
            "resp_status": int(row.get("status", 0) or 0),
            "resp_body": str(detail.get("resp_body", "") or ""),
            "in_scope": bool(in_scope_fn(url)),
            "source": "cdp",
        })
    return steps


def _step_type(method: str, path: str) -> str:
    lp = (path or "").lower()
    if any(tok in lp for tok in _AUTH_TOKENS):
        return "auth"
    if is_sensitive(lp):
        return "sensitive"
    if method in _STATE_METHODS:
        return "state-change"
    if any(seg.isdigit() or len(seg) >= 16 for seg in lp.strip("/").split("/") if seg):
        return "read-object"
    return "read"


def label_flow(steps: list[dict]) -> list[dict]:
    """Deterministic step_type per step. Never an LLM. An operator-set label wins and
    is never auto-overwritten (carried from the 2026-07-13 recorder spec)."""
    out: list[dict] = []
    for s in steps or []:
        rec = dict(s)
        ep = to_endpoint(rec) or {}
        path = ep.get("path") or ""
        if not rec.get("operator_set"):
            rec["step_type"] = _step_type(str(rec.get("method", "GET")).upper(), path)
        rec["sensitive"] = bool(is_sensitive(path))
        out.append(rec)
    return out


def _write_body(bodies: Path, seq: int, kind: str, text: str) -> str:
    """Body files are keyed by SEQ plus a content hash — deliberately NOT by
    endpoint_key like crawl.persist_instances, whose key makes two calls to the same
    endpoint overwrite each other. In an ordered flow that collision is the normal
    case (POST /cart three times), so seq is what keeps the steps distinct."""
    h = hashlib.sha256((text or "").encode("utf-8", "replace")).hexdigest()[:16]
    p = bodies / f"{seq:04d}-{kind}-{h}.txt"
    p.write_text(text or "", encoding="utf-8")
    return str(p)


def persist_flow(apex_dir, name: str, steps: list[dict], *, meta: dict) -> Path:
    """Write flows/<name>/{flow.json,steps.jsonl,bodies/}. Bodies are offloaded and
    replaced by refs so the jsonl stays small and the bodies stay addressable."""
    d = flow_dir(apex_dir, name)
    bodies = d / "bodies"
    bodies.mkdir(parents=True, exist_ok=True)
    labeled = label_flow(steps)
    lines: list[str] = []
    for s in labeled:
        rec = dict(s)
        seq = int(rec.get("seq", 0))
        rec["body_ref"] = _write_body(bodies, seq, "req", rec.pop("body", "") or "")
        rec["resp_body_ref"] = _write_body(bodies, seq, "resp",
                                           rec.pop("resp_body", "") or "")
        lines.append(json.dumps(rec))
    (d / "steps.jsonl").write_text("\n".join(lines) + ("\n" if lines else ""),
                                   encoding="utf-8")
    manifest = {
        "name": str(name),
        "created": int(time.time()),
        "steps_recorded": len(labeled),
        **dict(meta or {}),
        "steps": [{k: v for k, v in json.loads(ln).items()
                   if k in ("seq", "method", "url", "step_type", "sensitive",
                            "in_scope", "label", "operator_set", "body_ref",
                            "resp_body_ref", "resp_status")}
                  for ln in lines],
    }
    (d / "flow.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return d


def load_flow(apex_dir, name: str) -> dict | None:
    """Inverse of persist_flow, with bodies re-inlined. None when absent."""
    d = flow_dir(apex_dir, name)
    p = d / "steps.jsonl"
    if not p.exists():
        return None
    manifest = {}
    mp = d / "flow.json"
    if mp.exists():
        try:
            manifest = json.loads(mp.read_text(encoding="utf-8"))
        except ValueError:
            manifest = {}
    steps: list[dict] = []
    for line in p.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        for ref_key, out_key in (("body_ref", "body"), ("resp_body_ref", "resp_body")):
            ref = rec.get(ref_key)
            try:
                rec[out_key] = Path(ref).read_text(encoding="utf-8") if ref else ""
            except OSError:
                rec[out_key] = ""
        steps.append(rec)
    out = dict(manifest)
    out["steps"] = steps
    out.setdefault("name", str(name))
    out["meta"] = {k: v for k, v in manifest.items() if k != "steps"}
    return out
```

- [ ] **Step 5: Run the tests**

Run: `python3 -m pytest agent/tests/test_flow_recorder.py -v`
Expected: PASS, 12 tests. If `test_label_flow_assigns_step_types` disagrees on a boundary (for instance `/payment/charge` classifying as `state-change` rather than `sensitive`), fix `_step_type`'s ORDER of checks, not the test — sensitivity outranks method.

- [ ] **Step 6: Run the full suite**

Run: `python3 -m pytest agent/tests -q`
Expected: 0 failures; the branch baseline is 1567 passed, so expect 1567 + your new tests. `test_reference_skills.py::test_new_skills_are_rag_retrievable` is a known intermittent full-suite flake — if it is the ONLY failure, that counts as a pass; say so explicitly rather than chasing it.

- [ ] **Step 7: Commit**

```bash
git add agent/flow_recorder.py agent/config.py agent/tests/test_flow_recorder.py
git commit -m "feat(agent): ordered flow recorder

A business-logic flaw lives in a sequence, not an endpoint, but nothing recorded
one: crawl's harvest dedups by endpoint key and drops order and values, which
answers which endpoints exist rather than what happened in what order.

capture_ordered drains CDP network events in order with no dedup, keeping request
and response bodies and object ids while scrubbing credentials, and tagging
out-of-scope steps rather than dropping them so the ledger stays auditable.

Body files are keyed by seq plus content hash, deliberately unlike
crawl.persist_instances, whose endpoint_key hash makes two calls to the same
endpoint overwrite each other — in an ordered flow that collision is the normal
case, not an edge case.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01Bg5yCoehkyUYhgo8KFxqEt"
```

---

### Task 2: `browser_use_sidecar.py` — the capped driver

**Files:**
- Create: `agent/browser_use_sidecar.py`
- Test: `agent/tests/test_browser_use_sidecar.py`

**Interfaces:**
- Consumes from Task 1: nothing (independent).
- Consumes existing config: `FLOW_MAX_STEPS`, `FLOW_MAX_COST_USD`, `FLOW_STEP_TIMEOUT_S`, `FLOW_MODEL`, and `llm_cost_usd(model, input_tokens, output_tokens)` from `agent/config.py`.
- Produces for Task 4: `run_task(task, *, cdp_port, model=None, max_steps=None, max_cost_usd=None, spawn_fn=None, driver_dir=None) -> dict` returning `{"status": "completed"|"stalled"|"cap_reached"|"unavailable", "steps": int, "cost_usd": float, "why": str}`; and `sidecar_argv(task, *, cdp_port, model, max_steps, driver_dir) -> list[str]`.

The sidecar speaks to our wrapper over stdout: browser-use is driven by a small Python entry script we ship, which prints one JSON line per step (`{"event":"step","n":1,"input_tokens":…,"output_tokens":…}`) and a final `{"event":"done","status":…}`. The wrapper parses those lines, counts steps itself, computes cost from tokens via `llm_cost_usd`, and kills the process at either ceiling.

- [ ] **Step 1: Write the failing tests**

Create `agent/tests/test_browser_use_sidecar.py`:

```python
from amaterasu.agent import browser_use_sidecar as bs
from amaterasu.agent.config import FLOW_MAX_STEPS, FLOW_MODEL


class _Proc:
    """Fake subprocess: yields canned stdout lines, records whether it was killed."""
    def __init__(self, lines, rc=0):
        self._lines = list(lines)
        self.returncode = rc
        self.killed = False
        self.stdout = self

    def __iter__(self):
        for ln in self._lines:
            yield ln

    def kill(self):
        self.killed = True

    def wait(self, timeout=None):
        return self.returncode


def _spawn(lines, rc=0):
    proc = _Proc(lines, rc)
    return (lambda argv: proc), proc


def test_completed_run_reports_steps_and_cost():
    lines = ['{"event":"step","n":1,"input_tokens":1000,"output_tokens":100}\n',
             '{"event":"step","n":2,"input_tokens":1000,"output_tokens":100}\n',
             '{"event":"done","status":"completed","why":"reached payment step"}\n']
    spawn, proc = _spawn(lines)
    out = bs.run_task("buy a thing", cdp_port=9333, spawn_fn=spawn)
    assert out["status"] == "completed"
    assert out["steps"] == 2
    assert out["cost_usd"] > 0
    assert proc.killed is False


def test_step_cap_kills_the_process_and_keeps_the_count():
    lines = ['{"event":"step","n":%d,"input_tokens":10,"output_tokens":1}\n' % i
             for i in range(1, 10)]
    spawn, proc = _spawn(lines)
    out = bs.run_task("loop forever", cdp_port=9333, max_steps=3, spawn_fn=spawn)
    assert out["status"] == "cap_reached"
    assert out["steps"] == 3
    assert proc.killed is True
    assert "step" in out["why"].lower()


def test_cost_cap_kills_the_process():
    lines = ['{"event":"step","n":%d,"input_tokens":1000000,"output_tokens":1000000}\n'
             % i for i in range(1, 10)]
    spawn, proc = _spawn(lines)
    out = bs.run_task("expensive", cdp_port=9333, max_cost_usd=0.01, spawn_fn=spawn)
    assert out["status"] == "cap_reached"
    assert proc.killed is True
    assert "cost" in out["why"].lower()


def test_driver_reporting_a_stall_is_not_an_error():
    lines = ['{"event":"step","n":1,"input_tokens":10,"output_tokens":1}\n',
             '{"event":"done","status":"stalled","why":"captcha wall"}\n']
    spawn, _ = _spawn(lines)
    out = bs.run_task("checkout", cdp_port=9333, spawn_fn=spawn)
    assert out["status"] == "stalled"
    assert "captcha" in out["why"]
    assert out["steps"] == 1


def test_a_crashing_sidecar_returns_a_status_instead_of_raising():
    def spawn(argv):
        raise FileNotFoundError("browser-use venv missing")
    out = bs.run_task("x", cdp_port=9333, spawn_fn=spawn)
    assert out["status"] == "unavailable"
    assert out["steps"] == 0
    assert out["cost_usd"] == 0.0


def test_garbage_stdout_lines_are_ignored_not_fatal():
    lines = ["not json at all\n",
             '{"event":"step","n":1,"input_tokens":10,"output_tokens":1}\n',
             "\n",
             '{"event":"done","status":"completed","why":"ok"}\n']
    spawn, _ = _spawn(lines)
    out = bs.run_task("x", cdp_port=9333, spawn_fn=spawn)
    assert out["status"] == "completed" and out["steps"] == 1


def test_process_exiting_without_a_done_line_is_a_stall():
    spawn, _ = _spawn(['{"event":"step","n":1,"input_tokens":10,"output_tokens":1}\n'])
    out = bs.run_task("x", cdp_port=9333, spawn_fn=spawn)
    assert out["status"] == "stalled"


def test_argv_carries_the_cdp_port_task_and_model():
    argv = bs.sidecar_argv("buy a thing", cdp_port=9333, model=FLOW_MODEL,
                           max_steps=FLOW_MAX_STEPS, driver_dir="/tmp/bu")
    joined = " ".join(argv)
    assert "9333" in joined
    assert FLOW_MODEL in joined
    assert "buy a thing" in joined


def test_defaults_come_from_config():
    lines = ['{"event":"done","status":"completed","why":"ok"}\n']
    spawn, _ = _spawn(lines)
    out = bs.run_task("x", cdp_port=9333, spawn_fn=spawn)
    assert out["status"] == "completed"   # no caps passed -> config defaults apply
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_browser_use_sidecar.py -v`
Expected: FAIL — module does not exist.

- [ ] **Step 3: Write `agent/browser_use_sidecar.py`**

```python
"""browser-use as a capped subprocess sidecar (S1 design, 2026-09-08).

browser-use is the HANDS: it drives the Chrome amaterasu already launched, attaching
over that Chrome's CDP port. It is never imported into amaterasu's venv — it lives in
its own, reached only as a subprocess, so its async stack and heavy deps stay out of
ours and `--mock` stays honest.

The caps are enforced HERE, not trusted to the driver: we count the steps we observe
and kill the process at the ceiling. A stalled or capped run is a normal outcome that
hands control back to the operator, never an exception.
"""
from __future__ import annotations

import json
import os

from amaterasu.agent.config import (FLOW_MAX_COST_USD, FLOW_MAX_STEPS, FLOW_MODEL,
                                    llm_cost_usd)

DRIVER_DIR = os.environ.get("AMATERASU_BROWSER_USE_DIR",
                            "dependencies/audit-sources/tooling/browser-use")
_ENTRY = "amaterasu_flow_driver.py"   # the entry script we ship into DRIVER_DIR


def sidecar_argv(task: str, *, cdp_port: int, model: str, max_steps: int,
                 driver_dir: str) -> list[str]:
    """argv for the browser-use entry script inside its own venv."""
    return [os.path.join(str(driver_dir), ".venv", "bin", "python"),
            os.path.join(str(driver_dir), _ENTRY),
            "--task", str(task),
            "--cdp-port", str(cdp_port),
            "--model", str(model),
            "--max-steps", str(max_steps)]


def _default_spawn(argv):
    import subprocess
    return subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            text=True, bufsize=1)


def run_task(task: str, *, cdp_port: int, model: str | None = None,
             max_steps: int | None = None, max_cost_usd: float | None = None,
             spawn_fn=None, driver_dir: str | None = None) -> dict:
    """Drive one flow against the ALREADY-RUNNING Chrome at cdp_port.

    Returns {"status": "completed"|"stalled"|"cap_reached"|"unavailable",
             "steps": int, "cost_usd": float, "why": str} and NEVER raises into the
    caller — the recorder's ledger must survive any driver outcome.
    """
    model = model or FLOW_MODEL
    max_steps = FLOW_MAX_STEPS if max_steps is None else max_steps
    max_cost_usd = FLOW_MAX_COST_USD if max_cost_usd is None else max_cost_usd
    spawn_fn = spawn_fn or _default_spawn
    driver_dir = driver_dir or DRIVER_DIR

    argv = sidecar_argv(task, cdp_port=cdp_port, model=model, max_steps=max_steps,
                        driver_dir=driver_dir)
    try:
        proc = spawn_fn(argv)
    except Exception as exc:
        return {"status": "unavailable", "steps": 0, "cost_usd": 0.0,
                "why": f"sidecar could not start: {exc!r}"[:200]}

    steps = 0
    cost = 0.0
    status = None
    why = ""
    try:
        for raw in proc.stdout:
            try:
                ev = json.loads(raw)
            except (ValueError, TypeError):
                continue                      # driver chatter, not our protocol
            kind = ev.get("event")
            if kind == "step":
                steps += 1
                cost += (llm_cost_usd(model, ev.get("input_tokens") or 0,
                                      ev.get("output_tokens") or 0) or 0.0)
                if steps >= max_steps:
                    status, why = "cap_reached", f"step cap {max_steps} reached"
                    break
                if cost >= max_cost_usd:
                    status, why = "cap_reached", f"cost cap ${max_cost_usd} reached"
                    break
            elif kind == "done":
                status = str(ev.get("status") or "completed")
                why = str(ev.get("why") or "")
                break
    except Exception as exc:                  # a broken pipe is a stall, not a crash
        status, why = "stalled", f"sidecar stream failed: {exc!r}"[:200]

    if status == "cap_reached":
        try:
            proc.kill()
        except Exception:
            pass
    if status is None:
        status, why = "stalled", "sidecar exited without reporting a result"
    try:
        proc.wait(timeout=5)
    except Exception:
        pass
    return {"status": status, "steps": steps, "cost_usd": round(cost, 6), "why": why}
```

- [ ] **Step 4: Run the tests**

Run: `python3 -m pytest agent/tests/test_browser_use_sidecar.py -v`
Expected: PASS, 9 tests.

- [ ] **Step 5: Commit**

```bash
git add agent/browser_use_sidecar.py agent/tests/test_browser_use_sidecar.py
git commit -m "feat(agent): capped browser-use sidecar

browser-use drives the Chrome amaterasu already launched, attached over its CDP
port, as a subprocess in its own venv — never imported into ours, so its async
stack and heavy deps stay out of the agent package.

The step and cost caps are enforced by this wrapper rather than trusted to the
driver: it counts the steps it observes, prices them from reported tokens, and
kills the process at either ceiling. A stalled, capped or missing driver returns
a status instead of raising, because the recorder's ledger must survive any
driver outcome.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01Bg5yCoehkyUYhgo8KFxqEt"
```

---

### Task 3: `flow_prompts.py` — the instruction library

Plain data. This is the S1 half of the safety story: the recorder cannot un-buy what the driver bought.

**Files:**
- Create: `agent/flow_prompts.py`
- Test: `agent/tests/test_flow_prompts.py`

**Interfaces:**
- Produces for Task 4: `FLOW_TYPES: tuple[str, ...]`, `preamble(flow_type: str) -> str`, `build_task(flow_type: str, task: str, *, target: str) -> str`, `HARD_RULES: str`.

- [ ] **Step 1: Write the failing tests**

Create `agent/tests/test_flow_prompts.py`:

```python
import pytest

from amaterasu.agent import flow_prompts as fp


def test_every_flow_type_has_a_non_trivial_preamble():
    assert len(fp.FLOW_TYPES) >= 6
    for t in fp.FLOW_TYPES:
        text = fp.preamble(t)
        assert len(text) > 120, f"{t} preamble is too thin to steer a driver"
        assert t.split("-")[0] in text.lower() or t in text.lower()


def test_unknown_flow_type_falls_back_to_generic_not_an_error():
    text = fp.preamble("something-nobody-defined")
    assert isinstance(text, str) and text.strip()


@pytest.mark.parametrize("flow_type", ["checkout", "refund", "payout"])
def test_money_flows_forbid_completing_the_transaction(flow_type):
    """The recorder cannot un-buy something the driver bought. Every money flow's
    instructions must stop at the confirmation step."""
    text = (fp.preamble(flow_type) + fp.HARD_RULES).lower()
    assert "never" in text
    assert any(w in text for w in ("do not complete", "never complete", "stop at"))


def test_hard_rules_are_appended_to_every_built_task():
    built = fp.build_task("checkout", "add a laptop to the cart and reach payment",
                          target="https://shop.test")
    assert fp.HARD_RULES in built
    assert "add a laptop to the cart" in built
    assert "https://shop.test" in built


def test_build_task_with_no_flow_type_still_carries_the_hard_rules():
    built = fp.build_task(None, "poke around", target="https://shop.test")
    assert fp.HARD_RULES in built
    assert "poke around" in built


def test_hard_rules_forbid_destructive_and_out_of_target_actions():
    r = fp.HARD_RULES.lower()
    assert "payment" in r
    assert "delete" in r or "destructive" in r
    assert "stay on" in r or "do not navigate" in r or "only" in r
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_flow_prompts.py -v`
Expected: FAIL — module does not exist.

- [ ] **Step 3: Write `agent/flow_prompts.py`**

Write the module with `FLOW_TYPES = ("checkout", "coupon", "refund", "payout", "privilege-change", "account-settings")`, a `_PREAMBLES` dict mapping each to a paragraph that names what "done" means for that flow, which steps matter, and where to stop, plus:

```python
HARD_RULES = """
HARD RULES — these override the task:
- NEVER complete a real payment, and never spend real balance or credit. Stop at the
  confirmation step: reaching the page that would submit payment IS success.
- NEVER delete data, close an account, or take any other destructive action.
- Stay on the target host. Do not navigate to unrelated sites, and do not follow
  links off the target even when they look useful.
- Do not attempt to bypass a captcha or a bot wall. If you hit one, stop and report
  a stall — a human will take over in this same browser window.
- Do not submit real personal data. Use the placeholder values given to you.
- You are mapping how the flow works, not testing it. Do not modify values to
  probe for bugs; that happens later, under human review.
""".strip()


def preamble(flow_type) -> str: ...
def build_task(flow_type, task: str, *, target: str) -> str:
    """The driver's full instruction: flow-type preamble, then the operator's task,
    then the hard rules last so they are the most recent text in the context."""
```

Each preamble must contain the literal flow-type word (the test checks this) and be over 120 characters. Write all six in this shape — here is `checkout` in full, as the pattern to follow:

```python
_PREAMBLES = {
    "checkout": (
        "You are mapping a CHECKOUT flow. Walk it the way a real customer would: "
        "find a product, add it to the cart, open the cart, proceed to checkout, "
        "and fill in whatever the form requires using the placeholder details you "
        "were given. SUCCESS IS REACHING THE PAYMENT STEP — the screen that would "
        "submit payment. Stop there. Do not submit payment, do not enter real card "
        "details, and do not confirm an order. Every request the site makes along "
        "the way is being recorded, so take the ordinary path rather than a "
        "shortcut: the sequence is what matters, not the speed."
    ),
    "coupon": (...),            # applying a discount code and observing the recalculated total
    "refund": (...),            # locating a completed order and reaching the refund request form
    "payout": (...),            # reaching the withdrawal form without submitting it
    "privilege-change": (...),  # changing a role or permission on an object you own
    "account-settings": (...),  # changing a profile field and observing the save request
}
```

Write out the five `(...)` entries in the same voice and at the same length: say what the flow is, what the ordinary path through it looks like, what counts as success, and exactly where to stop. Each must name its own flow type in the text.

- [ ] **Step 4: Run the tests**

Run: `python3 -m pytest agent/tests/test_flow_prompts.py -v`
Expected: PASS, 8 tests (the parametrized case counts three times).

- [ ] **Step 5: Commit**

```bash
git add agent/flow_prompts.py agent/tests/test_flow_prompts.py
git commit -m "feat(agent): flow-type instruction library

Per-flow-type preambles (checkout, coupon, refund, payout, privilege change,
account settings) tell the driver what done means for that flow and where to stop,
and hard rules forbid completing a payment, spending balance, destructive actions,
navigating off target, and probing values.

This is S1's half of the safety story: the recorder cannot un-buy what the driver
bought, so the driver is told not to buy. Plain data, no LLM.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01Bg5yCoehkyUYhgo8KFxqEt"
```

---

### Task 4: `flow.py` — the CLI that wires Chrome, driver and recorder

**Files:**
- Create: `agent/flow.py`
- Create: `dependencies/audit-sources/tooling/browser-use/amaterasu_flow_driver.py` (the entry script the sidecar runs — it lives in the driver's venv directory, NOT in the agent package)
- Test: `agent/tests/test_flow_cli.py`

**Interfaces:**
- Consumes from Task 1: `flow_recorder.capture_ordered / persist_flow / load_flow / flow_dir`.
- Consumes from Task 2: `browser_use_sidecar.run_task`.
- Consumes from Task 3: `flow_prompts.build_task`.
- Consumes existing: `agent.browser.chrome_launch_argv(apex, apex_dir, in_patterns, *, headless, remote_debug_port, context=None) -> list[str]`; `agent.scope_gate.ScopeGate(in_patterns, out_patterns).allows(host_or_url) -> bool`; `agent.browser_backend.CDPBackend(live)`.
- Produces: `record(apex, *, apex_dir, task, name, flow_type, in_patterns, out_patterns, backend_fn, driver_fn, chrome_fn, headless=False) -> dict` and `main(argv=None) -> int`.

`record` takes every live thing as an injected seam — that is what makes this testable without a browser: `chrome_fn(argv) -> proc`, `backend_fn(port) -> backend`, `driver_fn(task, cdp_port) -> dict`.

- [ ] **Step 1: Write the failing tests**

Create `agent/tests/test_flow_cli.py`:

```python
from amaterasu.agent import flow as flow_mod


class _Backend:
    def __init__(self, rows): self.rows = rows
    def observe_network(self, since=None): return list(self.rows)
    def get_request(self, ref): return {"headers": {}, "body": None, "resp_body": ""}


def _rows(n, host="shop.test"):
    return [{"reqid": str(i), "method": "GET", "url": f"https://{host}/step{i}",
             "status": 200} for i in range(n)]


class _Chrome:
    def __init__(self): self.argv = None; self.killed = False
    def __call__(self, argv): self.argv = argv; return self
    def kill(self): self.killed = True
    def wait(self, timeout=None): return 0


def test_record_persists_an_ordered_flow(tmp_path):
    chrome = _Chrome()
    out = flow_mod.record(
        "shop.test", apex_dir=tmp_path, task="buy a thing", name="checkout",
        flow_type="checkout", in_patterns=["*.shop.test", "shop.test"],
        out_patterns=[], chrome_fn=chrome,
        backend_fn=lambda port: _Backend(_rows(3)),
        driver_fn=lambda task, cdp_port: {"status": "completed", "steps": 3,
                                          "cost_usd": 0.02, "why": "done"})
    assert out["status"] == "completed"
    loaded = flow_mod.flow_recorder.load_flow(tmp_path, "checkout")
    assert [s["seq"] for s in loaded["steps"]] == [0, 1, 2]
    assert loaded["task"] == "buy a thing"


def test_chrome_is_launched_with_the_cdp_port_the_driver_gets(tmp_path):
    seen = {}
    chrome = _Chrome()
    flow_mod.record(
        "shop.test", apex_dir=tmp_path, task="t", name="f", flow_type=None,
        in_patterns=["shop.test"], out_patterns=[], chrome_fn=chrome,
        backend_fn=lambda port: seen.setdefault("backend_port", port) or _Backend([]),
        driver_fn=lambda task, cdp_port: seen.setdefault("driver_port", cdp_port) or
        {"status": "completed", "steps": 0, "cost_usd": 0.0, "why": ""})
    argv_joined = " ".join(chrome.argv)
    assert str(seen["driver_port"]) in argv_joined
    assert seen["driver_port"] == seen["backend_port"]


def test_a_stalled_driver_still_persists_what_was_recorded(tmp_path):
    """Operator takeover depends on this: the driver giving up must never cost the
    steps already captured."""
    out = flow_mod.record(
        "shop.test", apex_dir=tmp_path, task="t", name="partial", flow_type=None,
        in_patterns=["shop.test"], out_patterns=[], chrome_fn=_Chrome(),
        backend_fn=lambda port: _Backend(_rows(2)),
        driver_fn=lambda task, cdp_port: {"status": "stalled", "steps": 2,
                                          "cost_usd": 0.01, "why": "captcha wall"})
    assert out["status"] == "stalled"
    loaded = flow_mod.flow_recorder.load_flow(tmp_path, "partial")
    assert len(loaded["steps"]) == 2


def test_an_unavailable_driver_still_records(tmp_path):
    """If browser-use cannot start at all, the Chrome and the recorder still stand —
    the operator drives by hand and the flow is captured anyway."""
    out = flow_mod.record(
        "shop.test", apex_dir=tmp_path, task="t", name="manual", flow_type=None,
        in_patterns=["shop.test"], out_patterns=[], chrome_fn=_Chrome(),
        backend_fn=lambda port: _Backend(_rows(4)),
        driver_fn=lambda task, cdp_port: {"status": "unavailable", "steps": 0,
                                          "cost_usd": 0.0, "why": "venv missing"})
    assert out["status"] == "unavailable"
    assert len(flow_mod.flow_recorder.load_flow(tmp_path, "manual")["steps"]) == 4


def test_out_of_scope_steps_are_recorded_but_tagged(tmp_path):
    rows = _rows(1) + [{"reqid": "9", "method": "GET",
                        "url": "https://tracker.evil/beacon", "status": 200}]
    flow_mod.record(
        "shop.test", apex_dir=tmp_path, task="t", name="mixed", flow_type=None,
        in_patterns=["shop.test"], out_patterns=[], chrome_fn=_Chrome(),
        backend_fn=lambda port: _Backend(rows),
        driver_fn=lambda task, cdp_port: {"status": "completed", "steps": 2,
                                          "cost_usd": 0.0, "why": ""})
    steps = flow_mod.flow_recorder.load_flow(tmp_path, "mixed")["steps"]
    assert [s["in_scope"] for s in steps] == [True, False]


def test_chrome_is_always_shut_down_even_when_the_driver_raises(tmp_path):
    chrome = _Chrome()
    def boom(task, cdp_port):
        raise RuntimeError("driver exploded")
    flow_mod.record(
        "shop.test", apex_dir=tmp_path, task="t", name="crash", flow_type=None,
        in_patterns=["shop.test"], out_patterns=[], chrome_fn=chrome,
        backend_fn=lambda port: _Backend(_rows(1)),
        driver_fn=boom)
    assert chrome.killed is True, "a leaked Chrome keeps re-exploiting the target"


def test_list_and_show_round_trip(tmp_path):
    flow_mod.record("shop.test", apex_dir=tmp_path, task="t", name="one",
                    flow_type=None, in_patterns=["shop.test"], out_patterns=[],
                    chrome_fn=_Chrome(), backend_fn=lambda port: _Backend(_rows(1)),
                    driver_fn=lambda task, cdp_port: {"status": "completed",
                                                      "steps": 1, "cost_usd": 0.0,
                                                      "why": ""})
    assert "one" in flow_mod.list_flows(tmp_path)
    assert flow_mod.show_flow(tmp_path, "one")["steps"][0]["seq"] == 0


def test_main_returns_nonzero_for_an_unknown_subcommand():
    assert flow_mod.main(["bogus"]) != 0
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_flow_cli.py -v`
Expected: FAIL — module does not exist.

- [ ] **Step 3: Write `agent/flow.py`**

The module must expose `flow_recorder` as an attribute (`from amaterasu.agent import flow_recorder`) — the tests reach it as `flow_mod.flow_recorder`. The core:

```python
def record(apex, *, apex_dir, task, name, flow_type, in_patterns, out_patterns,
           backend_fn, driver_fn, chrome_fn, headless=False) -> dict:
    """Launch our hardened Chrome, let the driver work it, and record the ordered
    ledger — whatever the driver does.

    The capture and the shutdown live in a `finally` on purpose. A driver that
    stalls, cannot start, or raises must never cost the steps already captured:
    that independence is what makes operator takeover work, and an orphaned Chrome
    keeps hitting the target after the run (a real incident in this repo's history).
    """
    gate = scope_gate_mod.ScopeGate(list(in_patterns), list(out_patterns or []))
    port = FLOW_CDP_PORT
    argv = browser_mod.chrome_launch_argv(apex, Path(apex_dir), list(in_patterns),
                                          headless=headless, remote_debug_port=port)
    proc = chrome_fn(argv)
    backend = backend_fn(port)
    result = {"status": "unavailable", "steps": 0, "cost_usd": 0.0, "why": ""}
    try:
        result = driver_fn(
            flow_prompts.build_task(flow_type, task, target=f"https://{apex}"),
            port) or result
    except Exception as exc:
        result = {"status": "stalled", "steps": 0, "cost_usd": 0.0,
                  "why": f"driver raised: {exc!r}"[:200]}
    finally:
        try:
            steps = flow_recorder.capture_ordered(backend, in_scope_fn=gate.allows)
        except Exception as exc:
            steps = []
            print(f"flow: capture failed ({exc!r}) — persisting an empty ledger")
        flow_recorder.persist_flow(
            apex_dir, name, steps,
            meta={"task": task, "flow_type": flow_type, "driver": "browser-use",
                  "model": FLOW_MODEL, "status": result.get("status"),
                  "steps": result.get("steps", 0),
                  "cost_usd": result.get("cost_usd", 0.0),
                  "why": result.get("why", ""),
                  "caps": {"max_steps": FLOW_MAX_STEPS,
                           "max_cost_usd": FLOW_MAX_COST_USD}})
        try:
            proc.kill()
            proc.wait(timeout=5)
        except Exception:
            pass
    return result
```

Note the two nested `try`s inside the `finally`: a capture that raises must still persist (an empty ledger is information), and a Chrome that will not die must not mask the result.

Add `list_flows(apex_dir) -> list[str]`, `show_flow(apex_dir, name) -> dict | None`, `label_flow_cmd(apex_dir, name) -> dict` (re-run the deterministic labeler, preserving `operator_set`), and `main(argv=None) -> int` with subcommands `record` / `list` / `show` / `label`, returning non-zero for an unknown subcommand.

- [ ] **Step 4: Write the driver entry script**

Create `dependencies/audit-sources/tooling/browser-use/amaterasu_flow_driver.py`. It runs INSIDE the browser-use venv (never imported by amaterasu). It must: parse `--task --cdp-port --model --max-steps`; construct browser-use's `ChatOpenAI` against `base_url="https://api.deepseek.com"` with `os.environ["DEEPSEEK_API_KEY"]`; connect to the existing Chrome over CDP at `127.0.0.1:<port>` rather than launching its own browser (consult the installed browser-use version's API for the exact connection parameter — check `.venv/lib/python*/site-packages/browser_use/` and the version's README before guessing); register a per-step callback that prints `{"event":"step","n":N,"input_tokens":I,"output_tokens":O}` as one JSON line and flushes; and print a final `{"event":"done","status":"completed"|"stalled","why":"..."}`. On any exception, print `{"event":"done","status":"stalled","why":"<repr>"}` and exit 0 — the wrapper treats a stall as a normal outcome, and a non-zero exit carries less information than a reported stall.

This script has no unit test (it runs in a venv the suite does not have); its contract is exercised through the fake `spawn_fn` in Task 2. State that plainly in the report rather than inventing a test that does not run it.

- [ ] **Step 5: Run the tests**

Run: `python3 -m pytest agent/tests/test_flow_cli.py -v`
Expected: PASS, 8 tests.

- [ ] **Step 6: Run the full suite**

Run: `python3 -m pytest agent/tests -q`
Expected: 0 failures (the flake exception from Task 1 Step 6 applies).

- [ ] **Step 7: Commit**

```bash
git add agent/flow.py agent/tests/test_flow_cli.py \
        dependencies/audit-sources/tooling/browser-use/amaterasu_flow_driver.py
git commit -m "feat(agent): flow record CLI

Wires the existing hardened Chrome (egress-proxied, WebRTC off, CDP port) to the
browser-use sidecar and the ordered recorder. Capture and Chrome shutdown happen
in a finally block, so a driver that stalls, cannot start, or raises never costs
the steps already recorded and never leaks a Chrome that keeps hitting the target.

That independence is the point: the autonomous driver is an accelerator, not a
dependency — when it gives up, the operator finishes the flow by hand in the same
window and the recording continues unchanged.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01Bg5yCoehkyUYhgo8KFxqEt"
```

---

### Task 5: Telemetry, and retire the leaking `run.sh` path

**Files:**
- Modify: `agent/flow.py` (emit events), `agent/roles/explore.md` (point at the new CLI), `agent/cost_report.py` (surface flow cost)
- Test: `agent/tests/test_flow_telemetry.py`

**Interfaces:**
- Consumes: `agent.telemetry.EventLog(apex_dir)` with `emit(type, *, host=None, phase=None, detail=None)`.
- Produces: events `flow_record_start {name, task, flow_type, driver, model}`, `flow_record_stop {name, driver, steps, cost_usd, status, steps_recorded}`, `flow_driver_stall {name, steps, why}`; and `analyze_run`'s result gains `"flows": {"recorded": int, "cost_usd": float, "stalled": int}`.

- [ ] **Step 1: Write the failing tests**

Create `agent/tests/test_flow_telemetry.py`:

```python
import json

from amaterasu.agent import cost_report
from amaterasu.agent import flow as flow_mod
from amaterasu.agent.tests.test_flow_cli import _Backend, _Chrome, _rows  # noqa: F401


def _events(apex_dir):
    p = apex_dir / "events.jsonl"
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]


def test_record_emits_start_and_stop(tmp_path):
    flow_mod.record("shop.test", apex_dir=tmp_path, task="t", name="f",
                    flow_type="checkout", in_patterns=["shop.test"], out_patterns=[],
                    chrome_fn=_Chrome(), backend_fn=lambda port: _Backend(_rows(2)),
                    driver_fn=lambda task, cdp_port: {"status": "completed",
                                                      "steps": 2, "cost_usd": 0.03,
                                                      "why": ""})
    types = [e["type"] for e in _events(tmp_path)]
    assert "flow_record_start" in types and "flow_record_stop" in types
    stop = [e for e in _events(tmp_path) if e["type"] == "flow_record_stop"][0]
    assert stop["detail"]["steps_recorded"] == 2
    assert stop["detail"]["status"] == "completed"


def test_a_stall_is_reported_as_its_own_event(tmp_path):
    """The stall rate is the measurement that makes the DOM-only DeepSeek choice
    revisable with evidence rather than argument."""
    flow_mod.record("shop.test", apex_dir=tmp_path, task="t", name="f",
                    flow_type="checkout", in_patterns=["shop.test"], out_patterns=[],
                    chrome_fn=_Chrome(), backend_fn=lambda port: _Backend(_rows(1)),
                    driver_fn=lambda task, cdp_port: {"status": "stalled", "steps": 1,
                                                      "cost_usd": 0.01,
                                                      "why": "captcha wall"})
    stalls = [e for e in _events(tmp_path) if e["type"] == "flow_driver_stall"]
    assert stalls and "captcha" in stalls[0]["detail"]["why"]


def test_cost_report_summarizes_flows():
    events = [
        {"type": "flow_record_stop", "detail": {"name": "a", "status": "completed",
                                                "cost_usd": 0.03, "steps_recorded": 9}},
        {"type": "flow_record_stop", "detail": {"name": "b", "status": "stalled",
                                                "cost_usd": 0.01, "steps_recorded": 2}},
    ]
    out = cost_report.analyze_run(events)
    assert out["flows"]["recorded"] == 2
    assert abs(out["flows"]["cost_usd"] - 0.04) < 1e-9
    assert out["flows"]["stalled"] == 1


def test_cost_report_flows_key_present_with_no_flow_events():
    out = cost_report.analyze_run([{"type": "llm_call", "detail": {"cost_usd": 1.0}}])
    assert out["flows"] == {"recorded": 0, "cost_usd": 0.0, "stalled": 0}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_flow_telemetry.py -v`
Expected: FAIL — no events emitted, no `"flows"` key.

- [ ] **Step 3: Emit the events in `agent/flow.py`**

Construct `EventLog(apex_dir)` in `record`, emit `flow_record_start` before launching Chrome, `flow_driver_stall` when the driver's status is `stalled` or `unavailable`, and `flow_record_stop` in the same `finally` that persists — so a crashed driver still produces a stop event carrying what was recorded.

- [ ] **Step 4: Aggregate in `agent/cost_report.py`**

Follow the existing style (accumulators beside the others; one `elif t == "flow_record_stop":` branch in the event loop; add the key to the returned dict):

```python
        elif t == "flow_record_stop":
            flows_recorded += 1
            flows_cost += d.get("cost_usd") or 0.0
            if d.get("status") in ("stalled", "unavailable"):
                flows_stalled += 1
```

- [ ] **Step 5: Retire the leaking driver path**

`dependencies/audit-sources/tooling/browser-use/run.sh` passes NO proxy, so the `explore` role leaks the real host IP on every invocation (the host runs no VPN; the egress layer is the only cover). Edit `agent/roles/explore.md` so the role no longer invokes `tooling/browser-use/run.sh`, and instead states that visual exploration goes through the egress-proxied Chrome — pointing at `python3 -m amaterasu.agent.flow record` for flow capture, and telling the agent to report and continue if it is unavailable rather than falling back to the leaking script. Do NOT delete `run.sh` (out of scope, and other callers may exist) — remove the *role's* reliance on it and add a one-line comment at the top of `run.sh` warning that it sends no proxy.

Then re-run `python3 -m amaterasu.plugin.assemble` if and only if the repo's convention requires regenerating `agents/` from `agent/roles/` (check `CLAUDE.md`'s Layout Notes — the committed `agents/` is a regenerated copy and must not be hand-edited). Stage whatever that regeneration changes.

- [ ] **Step 6: Run the tests and the full suite**

Run: `python3 -m pytest agent/tests/test_flow_telemetry.py -v`, then `python3 -m pytest agent/tests -q`.
Expected: PASS; 0 failures on the suite (flake exception as above).

- [ ] **Step 7: Commit**

```bash
git add agent/flow.py agent/cost_report.py agent/roles/explore.md \
        agent/tests/test_flow_telemetry.py \
        dependencies/audit-sources/tooling/browser-use/run.sh
git commit -m "feat(agent): flow telemetry; stop the explore role leaking the host IP

flow_record_start/stop and flow_driver_stall land in events.jsonl and are summed
by cost_report. The stall rate is the measurement that makes the DOM-only DeepSeek
choice revisable with evidence instead of argument.

The explore role drove tooling/browser-use/run.sh, which passes no proxy — on a
host with no VPN, where the egress layer is the only cover, every invocation
leaked the real IP. The role now goes through the egress-proxied Chrome, and the
script carries a warning at its top.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01Bg5yCoehkyUYhgo8KFxqEt"
```

---

## Verification (after all tasks)

- [ ] Full suite green: `python3 -m pytest {agent,arsenal,rag,plugin}/tests -q`
- [ ] `python3 -m amaterasu.agent.flow --help` from the PARENT directory prints the four subcommands.
- [ ] Confirm no `import browser_use` exists anywhere under `agent/`: `grep -rn "import browser_use" agent/ || echo clean`
- [ ] Live smoke is DEFERRED, consistent with SP1-SP4 and S0. Recording a real flow against a real target needs the egress mesh up and a browser-use venv; it is the first thing to do when S2 starts, and its result decides whether decision 6 (DOM-only) survives.

## Spec coverage

| Spec section | Task |
|---|---|
| `capture_ordered` / `label_flow` / `persist_flow` / `load_flow` | 1 |
| seq-keyed body store (the `crawl.persist_instances` collision) | 1 (`test_same_url_different_bodies_get_distinct_body_files`) |
| out-of-scope tagged not dropped | 1, 4 |
| `browser_use_sidecar.run_task`, step + cost caps, stall detection | 2 |
| per-flow-type instructions, never-complete-a-payment rules | 3 |
| `flow.py` CLI: record / list / show / label | 4 |
| recorder independent of driver (stall, unavailable, crash all still record) | 4 |
| Chrome reuse (`chrome_launch_argv`) — nothing new built | 4 |
| telemetry + stall rate measurement | 5 |
| closing the `run.sh` real-IP leak | 5 |
| dashboard UX | none — deferred to S1b by locked decision 5 |
| vision model | none — deferred by locked decision 6; the `model` seam keeps it reachable |
