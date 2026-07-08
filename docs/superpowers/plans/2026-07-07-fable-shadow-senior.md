# Fable Shadow-Senior + Consult Compare Panel — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Run a Claude Fable 5 "shadow senior" on every real consult with the *same* input as the live DeepSeek senior, in a background thread, and show both conversations side-by-side in a new dashboard panel — without changing the live hunt in any way.

**Architecture:** A pure side-car. In `orchestrator._run_consult`, right after the real DeepSeek senior dispatch, a `ShadowRunner` writes the DeepSeek half of a paired record synchronously and spawns a daemon thread that calls `claude -p --model claude-fable-5 --output-format stream-json` (capturing thinking + final advice), then appends the Fable half. Records land in `targets/<apex>/consults.jsonl` (two-phase, append-only, merged by `consult_id`). A new backend endpoint + React tab render the pairs. Off by default (`--consult-shadow`).

**Tech Stack:** Python 3 (stdlib `subprocess`/`threading`/`json`), the `claude` CLI (stream-json output), FastAPI (dashboard backend), React + Vite + vitest (frontend).

## Global Constraints

- **Package rooting:** every module imports as `amaterasu.<sub>`. Run pytest from **inside** the repo (`python3 -m pytest agent/tests`); `conftest.py` roots imports — no `PYTHONPATH`. Frontend tests: `cd dashboard/frontend && npm test` (vitest).
- **Zero pipeline change:** the DeepSeek senior still dispatches and drives the hunt exactly as today. The Fable shadow output is NEVER fed back into the hunt (does not drive, does not confirm). Every shadow failure resolves to a recorded `status:"error"` and MUST NOT raise into the hunt.
- **Off by default:** no `consult-shadow` flag ⇒ no `consults.jsonl` writes, no extra model calls, behavior byte-for-byte identical. Existing `agent/tests/test_consult.py` must keep passing untouched.
- **Read-only shadow:** the Fable senior gets a read-only MCP allowlist only (`rag_search`, `mcp__burp` read, `Read`, `Bash(cat/jq)`). NEVER attack tools (no dalfox/sqlmap/etc.), NEVER destructive actions. Same `in_scope` + ROE as the real senior.
- **Cache-hit consults are skipped** (no shadow) — a DeepSeek cache hit means no fresh DS answer to pair against.
- **Heavy transcripts stay out of `events.jsonl`** — they go to `consults.jsonl` only (keeps the graph lean).
- **Provider default is DeepSeek.** The shadow is additive and independent of `--provider`.

---

## File Structure

- **New** `agent/consult_shadow.py` — stream-json parsing, DeepSeek-thoughts flattening, claude command build, the Fable senior call, and the `ShadowRunner` (thread + append lock + two-phase records).
- **New** `agent/tests/test_consult_shadow.py` — unit tests for all of the above (injectable `run_fn`, no real subprocess).
- **Modify** `agent/deepseek/provider.py` — store `self.last_thoughts` + `self.last_cost_usd` after each `complete()` (additive).
- **Modify** `agent/orchestrator.py` — `_run_consult` shadow hook; `run()` gains `consult_shadow=None` + teardown `join()`; hunt-loop passes it to both `_run_consult` call sites; CLI flags `--consult-shadow` / `--consult-shadow-model`; `main()` builds the `ShadowRunner`.
- **Modify** `agent/tests/test_consult.py` — end-to-end: shadow on ⇒ `consults.jsonl` written; shadow off ⇒ no file (proves zero pipeline change).
- **Modify** `dashboard/backend/reader.py` — `parse_consults(apex_dir)` merge-by-`consult_id`.
- **Modify** `dashboard/backend/main.py` — `GET /api/targets/{apex}/consults`.
- **Modify** `dashboard/backend/tests/test_api.py` — endpoint test.
- **New** `dashboard/frontend/src/consultDiff.js` + `consultDiff.test.js` — pure diff helper + vitest.
- **New** `dashboard/frontend/src/screens/Consults.jsx` — the side-by-side panel.
- **Modify** `dashboard/frontend/src/api.js` — `fetchConsults(apex)`.
- **Modify** `dashboard/frontend/src/screens/TargetDetail.jsx` — add the "Consults" tab.

---

## Task 1: consult_shadow pure helpers (parse stream-json, flatten thoughts, build command)

**Files:**
- Create: `agent/consult_shadow.py`
- Test: `agent/tests/test_consult_shadow.py`

**Interfaces:**
- Produces:
  - `parse_stream_json(text: str) -> dict` → `{"reasoning": str, "result": str, "cost_usd": float|None, "is_error": bool}`
  - `thoughts_to_text(thoughts: list | None) -> str`
  - `build_command(body: str, *, model: str, mcp_config, allowed_tools: list[str], max_turns: int) -> list[str]`
  - `SHADOW_ALLOWED: list[str]`

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_consult_shadow.py
import json
from amaterasu.agent.consult_shadow import (
    parse_stream_json, thoughts_to_text, build_command, SHADOW_ALLOWED)


def _stream(*objs):
    return "\n".join(json.dumps(o) for o in objs) + "\n"


def test_parse_stream_json_collects_thinking_and_result():
    raw = _stream(
        {"type": "system", "subtype": "init"},
        {"type": "assistant", "message": {"content": [
            {"type": "thinking", "thinking": "the url param looks server-side"},
            {"type": "text", "text": "checking metadata"}]}},
        {"type": "assistant", "message": {"content": [
            {"type": "thinking", "thinking": "confirm with 169.254.169.254"}]}},
        {"type": "result", "subtype": "success", "is_error": False,
         "result": "```json\n{\"assessment\": \"likely ssrf\"}\n```",
         "total_cost_usd": 0.12},
    )
    out = parse_stream_json(raw)
    assert "server-side" in out["reasoning"]
    assert "169.254.169.254" in out["reasoning"]
    assert "likely ssrf" in out["result"]
    assert out["cost_usd"] == 0.12
    assert out["is_error"] is False


def test_parse_stream_json_error_result():
    raw = _stream({"type": "result", "subtype": "error_max_turns",
                   "is_error": True, "result": "", "total_cost_usd": 0.0})
    out = parse_stream_json(raw)
    assert out["is_error"] is True
    assert out["result"] == ""


def test_parse_stream_json_tolerates_junk_lines():
    raw = "not json\n" + _stream(
        {"type": "result", "subtype": "success", "is_error": False,
         "result": "hi", "total_cost_usd": None})
    out = parse_stream_json(raw)
    assert out["result"] == "hi"
    assert out["cost_usd"] is None


def test_thoughts_to_text_flattens_deepseek_sink():
    thoughts = [
        {"text": "probing", "reasoning": "idor smell on /orders/{id}",
         "tool_calls": [{"name": "rag_search", "args": "{}"}]},
        {"text": "", "reasoning": "owner token differs", "tool_calls": []},
    ]
    txt = thoughts_to_text(thoughts)
    assert "idor smell" in txt
    assert "owner token differs" in txt
    assert thoughts_to_text(None) == ""
    assert thoughts_to_text([]) == ""


def test_build_command_is_readonly_stream_json():
    cmd = build_command("do the thing", model="claude-fable-5",
                        mcp_config="/tmp/mcp.json",
                        allowed_tools=SHADOW_ALLOWED, max_turns=30)
    assert cmd[:2] == ["claude", "-p"]
    assert "do the thing" in cmd
    assert "--model" in cmd and "claude-fable-5" in cmd
    assert "stream-json" in cmd
    assert "--verbose" in cmd
    assert "--mcp-config" in cmd and "/tmp/mcp.json" in cmd
    # read-only allowlist — no attack tools
    joined = ",".join(SHADOW_ALLOWED)
    assert "rag_search" in joined
    assert "dalfox" not in joined and "sqlmap" not in joined
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_consult_shadow.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'amaterasu.agent.consult_shadow'`

- [ ] **Step 3: Write minimal implementation**

```python
# agent/consult_shadow.py
"""Fable shadow-senior side-car: run a claude-fable-5 senior on the SAME consult
input as the live DeepSeek senior, in a background thread, and record both sides
to targets/<apex>/consults.jsonl for side-by-side comparison. Never feeds back
into the hunt; every failure is recorded, never raised."""
from __future__ import annotations

import json

# Read-only senior hands ONLY. The shadow must never send attack traffic, so it
# gets rag_search + burp(read) + file reads — never the arsenal attack tools.
SHADOW_ALLOWED = ["mcp__rag__rag_search", "mcp__burp__*", "Read",
                  "Bash(cat:*)", "Bash(jq:*)"]


def parse_stream_json(text: str) -> dict:
    """Flatten a `claude -p --output-format stream-json` transcript into
    {reasoning, result, cost_usd, is_error}. Thinking blocks across all
    assistant messages are concatenated into `reasoning`; the terminal
    `result` object supplies the final text + cost + error flag. Junk /
    partial lines are skipped."""
    reasoning_parts: list[str] = []
    result, cost_usd, is_error = "", None, False
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        if obj.get("type") == "assistant":
            content = (obj.get("message") or {}).get("content") or []
            for block in content:
                if isinstance(block, dict) and block.get("type") == "thinking":
                    t = str(block.get("thinking", "")).strip()
                    if t:
                        reasoning_parts.append(t)
        elif obj.get("type") == "result":
            result = obj.get("result") or ""
            cost_usd = obj.get("total_cost_usd")
            is_error = bool(obj.get("is_error"))
    return {"reasoning": "\n\n".join(reasoning_parts), "result": result,
            "cost_usd": cost_usd, "is_error": is_error}


def thoughts_to_text(thoughts) -> str:
    """Flatten the DeepSeek telemetry thoughts_sink (list of {text, reasoning,
    tool_calls}) into a single readable reasoning string for the record."""
    if not thoughts:
        return ""
    parts: list[str] = []
    for t in thoughts:
        if not isinstance(t, dict):
            continue
        reasoning = str(t.get("reasoning", "")).strip()
        if reasoning:
            parts.append(reasoning)
        text = str(t.get("text", "")).strip()
        if text:
            parts.append(text)
    return "\n\n".join(parts)


def build_command(body: str, *, model: str, mcp_config, allowed_tools: list[str],
                  max_turns: int) -> list[str]:
    """The exact `claude -p` argv for a read-only stream-json senior run."""
    cmd = ["claude", "-p", body,
           "--model", model,
           "--output-format", "stream-json", "--verbose",
           "--permission-mode", "bypassPermissions",
           "--max-turns", str(max_turns),
           "--disable-slash-commands"]
    if mcp_config:
        cmd += ["--mcp-config", str(mcp_config), "--strict-mcp-config",
                "--allowedTools", ",".join(allowed_tools)]
    return cmd
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_consult_shadow.py -v`
Expected: PASS (5 tests)

- [ ] **Step 5: Commit**

```bash
git add agent/consult_shadow.py agent/tests/test_consult_shadow.py
git commit -m "feat(consult): shadow-senior stream-json parse + command build helpers

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 2: run_fable_senior — the injectable Fable dispatch

**Files:**
- Modify: `agent/consult_shadow.py`
- Test: `agent/tests/test_consult_shadow.py`

**Interfaces:**
- Consumes: `parse_stream_json`, `build_command`, `SHADOW_ALLOWED` (Task 1); `amaterasu.agent.dispatch.extract_json`; `amaterasu.agent.provider._matched_marker`.
- Produces:
  - `run_fable_senior(body, *, model, mcp_config, allowed_tools, in_scope, timeout=600, max_turns=30, run_fn=None) -> dict` → `{"advice": dict, "reasoning": str, "raw": str, "model": str, "latency_ms": int, "cost_usd": float|None, "status": "ok"|"error"}`
  - `default_run_fn(body, *, model, mcp_config, allowed_tools, max_turns, timeout) -> str` (real subprocess; injectable-out for tests)

- [ ] **Step 1: Write the failing test**

```python
# append to agent/tests/test_consult_shadow.py
from amaterasu.agent.consult_shadow import run_fable_senior


def _ok_stream():
    import json as _j
    return "\n".join(_j.dumps(o) for o in [
        {"type": "assistant", "message": {"content": [
            {"type": "thinking", "thinking": "reflected param, try metadata"}]}},
        {"type": "result", "subtype": "success", "is_error": False,
         "result": "```json\n{\"assessment\": \"real\", \"confidence\": 0.7}\n```",
         "total_cost_usd": 0.09},
    ]) + "\n"


def test_run_fable_senior_ok():
    seen = {}
    def fake_run(body, *, model, mcp_config, allowed_tools, max_turns, timeout):
        seen["model"] = model
        return _ok_stream()
    out = run_fable_senior("consult body", model="claude-fable-5",
                           mcp_config="/tmp/m.json", allowed_tools=["x"],
                           in_scope=["t.com"], run_fn=fake_run)
    assert out["status"] == "ok"
    assert out["advice"]["assessment"] == "real"
    assert out["advice"]["confidence"] == 0.7
    assert "metadata" in out["reasoning"]
    assert out["cost_usd"] == 0.09
    assert isinstance(out["latency_ms"], int)
    assert seen["model"] == "claude-fable-5"


def test_run_fable_senior_error_result_is_status_error():
    def fake_run(**kw):
        import json as _j
        return _j.dumps({"type": "result", "is_error": True,
                         "result": "", "total_cost_usd": 0.0}) + "\n"
    out = run_fable_senior("b", model="m", mcp_config=None, allowed_tools=[],
                           in_scope=[], run_fn=fake_run)
    assert out["status"] == "error"
    assert out["advice"] == {}


def test_run_fable_senior_limit_marker_is_error():
    def fake_run(**kw):
        return "usage limit reached, resets 5pm"
    out = run_fable_senior("b", model="m", mcp_config=None, allowed_tools=[],
                           in_scope=[], run_fn=fake_run)
    assert out["status"] == "error"


def test_run_fable_senior_run_fn_raises_is_error():
    def fake_run(**kw):
        raise RuntimeError("boom")
    out = run_fable_senior("b", model="m", mcp_config=None, allowed_tools=[],
                           in_scope=[], run_fn=fake_run)
    assert out["status"] == "error"
    assert out["advice"] == {}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_consult_shadow.py -k run_fable -v`
Expected: FAIL with `ImportError: cannot import name 'run_fable_senior'`

- [ ] **Step 3: Write minimal implementation**

```python
# add to agent/consult_shadow.py (imports at top)
import subprocess
import time

from amaterasu.agent.dispatch import extract_json
from amaterasu.agent.provider import _matched_marker
```

```python
# add functions to agent/consult_shadow.py
def default_run_fn(body, *, model, mcp_config, allowed_tools, max_turns, timeout) -> str:
    cmd = build_command(body, model=model, mcp_config=mcp_config,
                        allowed_tools=allowed_tools, max_turns=max_turns)
    p = subprocess.run(cmd, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=timeout)
    return p.stdout or ""


def run_fable_senior(body, *, model, mcp_config, allowed_tools, in_scope,
                     timeout: int = 600, max_turns: int = 30, run_fn=None) -> dict:
    """Dispatch the Fable senior and normalize the reply. Never raises: any
    failure (subprocess error, timeout, usage/auth limit, error result,
    non-JSON) returns status='error' with advice={} and whatever text we got."""
    run_fn = run_fn or default_run_fn
    start = time.monotonic()
    stub = {"advice": {}, "reasoning": "", "raw": "", "model": model,
            "latency_ms": 0, "cost_usd": None, "status": "error"}
    try:
        raw = run_fn(body, model=model, mcp_config=mcp_config,
                     allowed_tools=allowed_tools, max_turns=max_turns,
                     timeout=timeout)
    except Exception:
        stub["latency_ms"] = int(round((time.monotonic() - start) * 1000))
        return stub
    parsed = parse_stream_json(raw)
    stub["latency_ms"] = int(round((time.monotonic() - start) * 1000))
    stub["raw"] = parsed["result"] or raw[:2000]
    stub["reasoning"] = parsed["reasoning"]
    stub["cost_usd"] = parsed["cost_usd"]
    # Usage/auth/limit notice — never parse as advice.
    if _matched_marker(parsed["result"]) or _matched_marker(raw):
        return stub
    if parsed["is_error"]:
        return stub
    advice = extract_json(parsed["result"])
    stub["advice"] = advice if isinstance(advice, dict) else {}
    stub["status"] = "ok"
    return stub
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_consult_shadow.py -v`
Expected: PASS (9 tests total)

- [ ] **Step 5: Commit**

```bash
git add agent/consult_shadow.py agent/tests/test_consult_shadow.py
git commit -m "feat(consult): run_fable_senior — failure-isolated shadow dispatch

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 3: ShadowRunner — two-phase records + background thread + join

**Files:**
- Modify: `agent/consult_shadow.py`
- Test: `agent/tests/test_consult_shadow.py`

**Interfaces:**
- Consumes: `run_fable_senior` (Task 2).
- Produces:
  - `ShadowRunner(consults_path, *, model="claude-fable-5", mcp_config=None, allowed_tools=None, in_scope=None, timeout=600, run_fn=None)`
  - `.submit(*, host, url, vuln_class, body, request, context, deepseek) -> str` (returns consult_id; writes DS half now, spawns Fable thread)
  - `.join(timeout: float = 120.0) -> None`
  - `parse_consults_records(records: list[dict]) -> list[dict]` (pure merge — reused by the dashboard reader in Task 6)

- [ ] **Step 1: Write the failing test**

```python
# append to agent/tests/test_consult_shadow.py
from pathlib import Path
from amaterasu.agent.consult_shadow import ShadowRunner, parse_consults_records


def _read_lines(p):
    import json as _j
    return [_j.loads(l) for l in Path(p).read_text().splitlines() if l.strip()]


def test_shadow_runner_writes_ds_half_then_fable_update(tmp_path):
    cp = tmp_path / "consults.jsonl"
    def fake_run(**kw):
        import json as _j
        return _j.dumps({"type": "result", "is_error": False,
                         "result": "```json\n{\"assessment\":\"fb\"}\n```",
                         "total_cost_usd": 0.02}) + "\n"
    r = ShadowRunner(cp, model="claude-fable-5", run_fn=fake_run)
    cid = r.submit(host="api.t.com", url="https://api.t.com/x", vuln_class="ssrf",
                   body="consult body", request={"reason": "blocked"},
                   context={"fingerprint": {}, "triage_seed": None, "rag_intel": []},
                   deepseek={"advice": {"assessment": "ds"}, "reasoning": "ds why",
                             "raw": "ds raw", "model": "deepseek-v4-pro",
                             "latency_ms": None, "cost_usd": None})
    r.join(timeout=5.0)
    recs = _read_lines(cp)
    ds = [x for x in recs if x.get("kind") != "fable_update"][0]
    fu = [x for x in recs if x.get("kind") == "fable_update"][0]
    assert ds["consult_id"] == cid
    assert ds["host"] == "api.t.com" and ds["vuln_class"] == "ssrf"
    assert ds["deepseek"]["advice"]["assessment"] == "ds"
    assert ds["fable"]["status"] == "pending"
    assert fu["consult_id"] == cid
    assert fu["fable"]["advice"]["assessment"] == "fb"
    assert fu["fable"]["status"] == "ok"


def test_parse_consults_records_merges_by_consult_id():
    recs = [
        {"consult_id": "c1", "ts": "2026-07-07T00:00:01Z", "host": "a",
         "deepseek": {"advice": {"x": 1}}, "fable": {"status": "pending"}},
        {"consult_id": "c1", "kind": "fable_update",
         "fable": {"advice": {"y": 2}, "status": "ok"}},
        {"consult_id": "c0", "ts": "2026-07-07T00:00:00Z", "host": "b",
         "deepseek": {"advice": {}}, "fable": {"status": "pending"}},
    ]
    pairs = parse_consults_records(recs)
    assert [p["consult_id"] for p in pairs] == ["c0", "c1"]     # sorted by ts
    c1 = [p for p in pairs if p["consult_id"] == "c1"][0]
    assert c1["fable"]["status"] == "ok"
    assert c1["fable"]["advice"]["y"] == 2


def test_shadow_runner_fable_failure_isolated(tmp_path):
    cp = tmp_path / "consults.jsonl"
    def boom(**kw):
        raise RuntimeError("no network")
    r = ShadowRunner(cp, run_fn=boom)
    r.submit(host="h", url="u", vuln_class="idor", body="b",
             request={}, context={}, deepseek={"advice": {}})
    r.join(timeout=5.0)
    recs = _read_lines(cp)
    fu = [x for x in recs if x.get("kind") == "fable_update"][0]
    assert fu["fable"]["status"] == "error"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_consult_shadow.py -k shadow_runner -v`
Expected: FAIL with `ImportError: cannot import name 'ShadowRunner'`

- [ ] **Step 3: Write minimal implementation**

```python
# add to agent/consult_shadow.py (imports at top)
import threading
import time as _time
from datetime import datetime, timezone
from pathlib import Path
```

```python
# add to agent/consult_shadow.py
def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_consults_records(records: list[dict]) -> list[dict]:
    """Merge a consults.jsonl record stream into paired dicts, keyed by
    consult_id, ordered by the DS record's ts. A `fable_update` overlays its
    `fable` onto the base record's fable half."""
    base: dict[str, dict] = {}
    for rec in records:
        cid = rec.get("consult_id")
        if not cid:
            continue
        if rec.get("kind") == "fable_update":
            if cid in base:
                base[cid]["fable"] = rec.get("fable", base[cid].get("fable", {}))
        else:
            base[cid] = dict(rec)
    return sorted(base.values(), key=lambda r: r.get("ts", ""))


class ShadowRunner:
    """Owns consults.jsonl (append lock) + the background Fable threads.

    submit() writes the DeepSeek half immediately and spawns a daemon thread
    that runs the Fable senior and appends the fable_update. Nothing here can
    raise into the hunt: the worker wraps everything and records status=error."""

    def __init__(self, consults_path, *, model="claude-fable-5", mcp_config=None,
                 allowed_tools=None, in_scope=None, timeout=600, run_fn=None):
        self.path = Path(consults_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.model = model
        self.mcp_config = mcp_config
        self.allowed_tools = allowed_tools if allowed_tools is not None else SHADOW_ALLOWED
        self.in_scope = in_scope or []
        self.timeout = timeout
        self.run_fn = run_fn
        self._lock = threading.Lock()
        self._threads: list[threading.Thread] = []
        self._counter = 0

    def _append(self, record: dict) -> None:
        line = json.dumps(record) + "\n"
        with self._lock:
            try:
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(line)
            except OSError as exc:
                print(f"consult_shadow: append failed ({exc}) — continuing")

    def submit(self, *, host, url, vuln_class, body, request, context, deepseek) -> str:
        with self._lock:
            n = self._counter
            self._counter += 1
        consult_id = f"{host}-{n}"
        self._append({
            "consult_id": consult_id, "ts": _now_iso(), "host": host, "url": url,
            "vuln_class": vuln_class, "request": request, "context": context,
            "deepseek": deepseek, "fable": {"status": "pending"},
        })

        def _worker():
            try:
                fable = run_fable_senior(
                    body, model=self.model, mcp_config=self.mcp_config,
                    allowed_tools=self.allowed_tools, in_scope=self.in_scope,
                    timeout=self.timeout, run_fn=self.run_fn)
            except Exception:  # defense in depth — run_fable_senior already guards
                fable = {"advice": {}, "reasoning": "", "raw": "",
                         "model": self.model, "status": "error"}
            self._append({"consult_id": consult_id, "kind": "fable_update",
                          "fable": fable})

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        self._threads.append(t)
        return consult_id

    def join(self, timeout: float = 120.0) -> None:
        """Best-effort drain at run teardown. Still-running threads leave their
        record at fable.status='pending' (the panel shows it as pending)."""
        deadline = _time.monotonic() + timeout
        for t in list(self._threads):
            remaining = max(0.0, deadline - _time.monotonic())
            t.join(timeout=remaining)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_consult_shadow.py -v`
Expected: PASS (12 tests total)

- [ ] **Step 5: Commit**

```bash
git add agent/consult_shadow.py agent/tests/test_consult_shadow.py
git commit -m "feat(consult): ShadowRunner two-phase records + bg thread + merge

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 4: DeepSeekProvider exposes last_thoughts + last_cost_usd

**Files:**
- Modify: `agent/deepseek/provider.py` (`_emit_llm_call` ~line 77, `complete` ~line 135)
- Test: `agent/deepseek/tests/test_provider.py` (create if absent)

**Interfaces:**
- Produces: after any `DeepSeekProvider.complete()`, `self.last_thoughts: list` (the thoughts_sink) and `self.last_cost_usd: float|None` are set. Read by `_run_consult` (Task 5).

- [ ] **Step 1: Write the failing test**

```python
# agent/deepseek/tests/test_provider.py
from amaterasu.agent.deepseek.provider import DeepSeekProvider


class _Msg:
    def __init__(self, content, reasoning=""):
        self.content = content
        self.reasoning_content = reasoning
        self.tool_calls = None
        self.usage = None


def test_complete_records_last_thoughts_and_cost(monkeypatch):
    # inject a fake shell_exec so construction never touches docker
    prov = DeepSeekProvider(["t.com"], shell_exec=lambda *a, **k: ("", 0))
    # Inject a create_fn that returns one final (no-tool) message.
    monkeypatch.setattr(prov, "_make_create_fn",
                        lambda model, tools, thinking: (lambda messages: _Msg("```json\n{}\n```")))
    monkeypatch.setattr(prov._executor, "schemas", lambda: [])
    text = prov.complete("hi", model="deepseek-v4-pro")
    assert isinstance(prov.last_thoughts, list)
    assert hasattr(prov, "last_cost_usd")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/deepseek/tests/test_provider.py -v`
Expected: FAIL with `AttributeError: 'DeepSeekProvider' object has no attribute 'last_thoughts'`

- [ ] **Step 3: Write minimal implementation**

In `agent/deepseek/provider.py`, initialize the attributes in `__init__` (add near the other instance attrs) and set them at the end of `complete`. Find the end of `complete` (currently):

```python
        self._emit_llm_call(model, usage_sink, thoughts_sink)
        return text
```

Replace with:

```python
        self.last_thoughts = list(thoughts_sink)
        from amaterasu.agent.config import llm_cost_usd
        in_tok = sum(getattr(u, "prompt_tokens", 0) or 0 for u in usage_sink)
        out_tok = sum(getattr(u, "completion_tokens", 0) or 0 for u in usage_sink)
        self.last_cost_usd = llm_cost_usd(model, in_tok, out_tok)
        self._emit_llm_call(model, usage_sink, thoughts_sink)
        return text
```

And in `DeepSeekProvider.__init__`, add:

```python
        self.last_thoughts: list = []
        self.last_cost_usd = None
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/deepseek/tests/test_provider.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add agent/deepseek/provider.py agent/deepseek/tests/test_provider.py
git commit -m "feat(deepseek): expose last_thoughts + last_cost_usd for consult shadow

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 5: Orchestrator wiring — hook, run() param, teardown join, CLI flags

**Files:**
- Modify: `agent/orchestrator.py` — `_run_consult` (line 150), `run()` signature (line 353) + hunt loop call sites (715, 794) + teardown (899), `_build_parser` (953), `main()` (1048-1105)
- Test: `agent/tests/test_consult.py`

**Interfaces:**
- Consumes: `ShadowRunner`, `thoughts_to_text` (Task 3/1); `DeepSeekProvider.last_thoughts`/`last_cost_usd` (Task 4).
- Produces: `run(..., consult_shadow=None)`; CLI `--consult-shadow` / `--consult-shadow-model`.

- [ ] **Step 1: Write the failing test**

```python
# append to agent/tests/test_consult.py
import json
from pathlib import Path
from amaterasu.agent import orchestrator as orch
from amaterasu.agent.consult_shadow import ShadowRunner
from amaterasu.agent.provider import FakeProvider


def _fable_stream(assessment):
    return json.dumps({"type": "result", "is_error": False,
                       "result": f"```json\n{{\"assessment\":\"{assessment}\"}}\n```",
                       "total_cost_usd": 0.01}) + "\n"


def test_run_consult_submits_shadow(tmp_path):
    """When a shadow runner is passed, a real consult writes a paired record;
    the hunt's own return value is unchanged (shadow output not fed back)."""
    apex_dir = tmp_path / "t.com"
    apex_dir.mkdir(parents=True)
    shadow = ShadowRunner(apex_dir / "consults.jsonl",
                          run_fn=lambda **kw: _fable_stream("fb-advice"))
    # DeepSeek senior reply then a continued-hunt reply (a candidate list).
    provider = FakeProvider([
        "```json\n{\"assessment\":\"ds-advice\",\"next_probe\":"
        "{\"request\":\"GET /x\",\"expect\":\"200\"}}\n```",   # senior
        "```json\n[]\n```",                                       # continued hunt
    ])
    apex = orch.Apex(apex_dir)
    apex.add_subdomain("t.com", live=True, tech=[], tier="core")
    sd = apex.subdomain("t.com")
    sd.state["fingerprint"] = {"server": "nginx"}
    sd.save()
    ledger = orch.consult_mod.ConsultLedger(1, cache_path=apex_dir / "cc.json")
    item = {"url": "https://t.com/x", "vuln_class": "ssrf", "seed": None, "case": "root"}
    req = {"reason": "blocked", "signal": "reflected", "tried": ["GET /x"],
           "host": "t.com", "vuln_class": "ssrf"}
    elog = orch.EventLog(apex_dir)
    orch._run_consult(item, req, "lead-1", apex, {"host": "t.com"}, sd, ledger,
                      "deepseek-v4-pro", ["t.com"], provider,
                      (lambda phase, **kw: "deepseek-v4-pro"), [],
                      (lambda p: None), elog, shadow=shadow)
    shadow.join(timeout=5.0)
    recs = [json.loads(l) for l in (apex_dir / "consults.jsonl").read_text().splitlines() if l.strip()]
    ds = [r for r in recs if r.get("kind") != "fable_update"][0]
    fu = [r for r in recs if r.get("kind") == "fable_update"][0]
    assert ds["deepseek"]["advice"]["assessment"] == "ds-advice"
    assert fu["fable"]["advice"]["assessment"] == "fb-advice"


def test_run_consult_no_shadow_writes_nothing(tmp_path):
    apex_dir = tmp_path / "t.com"
    apex_dir.mkdir(parents=True)
    provider = FakeProvider([
        "```json\n{\"assessment\":\"ds\"}\n```",
        "```json\n[]\n```",
    ])
    apex = orch.Apex(apex_dir)
    apex.add_subdomain("t.com", live=True, tech=[], tier="core")
    sd = apex.subdomain("t.com"); sd.state["fingerprint"] = {}; sd.save()
    ledger = orch.consult_mod.ConsultLedger(1, cache_path=apex_dir / "cc.json")
    item = {"url": "https://t.com/x", "vuln_class": "ssrf", "seed": None, "case": "root"}
    req = {"reason": "blocked", "signal": "s", "tried": ["x"],
           "host": "t.com", "vuln_class": "ssrf"}
    elog = orch.EventLog(apex_dir)
    orch._run_consult(item, req, "lead-1", apex, {"host": "t.com"}, sd, ledger,
                      "deepseek-v4-pro", ["t.com"], provider,
                      (lambda phase, **kw: "deepseek-v4-pro"), [],
                      (lambda p: None), elog)   # no shadow
    assert not (apex_dir / "consults.jsonl").exists()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_consult.py -k run_consult -v`
Expected: FAIL — `_run_consult()` has no `shadow` keyword (`TypeError: _run_consult() got an unexpected keyword argument 'shadow'`)

- [ ] **Step 3: Write minimal implementation**

3a. In `agent/orchestrator.py`, add the import near the top with the other `agent` imports:

```python
from amaterasu.agent.consult_shadow import thoughts_to_text as _thoughts_to_text
```

3b. Change the `_run_consult` signature (line 150) to add `shadow=None`:

```python
def _run_consult(item, req, key, apex, sub, sd, ledger, heavy, in_scope, provider, pick,
                 intel, set_phase, elog, *, session=None, shadow=None):
```

3c. Inside `_run_consult`, in the `if advice is None:` block, immediately after `ledger.cache_put(req, advice)` (line 169), add the shadow submit:

```python
        if shadow is not None:
            fp = sd.state.get("fingerprint", {})
            ds_cost = getattr(provider, "last_cost_usd", None)
            ds_reasoning = _thoughts_to_text(getattr(provider, "last_thoughts", None))
            shadow.submit(
                host=sub["host"], url=item.get("url"),
                vuln_class=item.get("vuln_class"),
                body=_senior_body(item, req, intel, fp),
                request=req,
                context={"fingerprint": fp, "triage_seed": item.get("seed"),
                         "rag_intel": intel},
                deepseek={"advice": advice, "reasoning": ds_reasoning,
                          "raw": sres.get("raw", ""), "model": heavy,
                          "latency_ms": None, "cost_usd": ds_cost})
```

3d. Change the `run()` signature (line 353-363) to add `consult_shadow=None` (add to the keyword-only params, e.g. after `vpn_check_fn=None`):

```python
        vpn_check_fn=None, consult_shadow=None) -> Apex:
```

3e. Pass it at BOTH `_run_consult` call sites. Line 715:

```python
            data = _run_consult(item, data, key, apex, sub, sd, ledger, heavy,
                                in_scope, provider, pick, intel, _set_phase, elog,
                                session=session, shadow=consult_shadow)
```

Line 794 (the forced-consult-before-discard site) — add `shadow=consult_shadow` to that call the same way (match its existing argument list, appending `, shadow=consult_shadow`).

3f. In `run()` teardown, right after `elog.stop_heartbeat()` (line 899), add:

```python
    if consult_shadow is not None:
        consult_shadow.join(timeout=120.0)
```

3g. In `_build_parser` (after the `--crawl` arg, ~line 1003), add:

```python
    p.add_argument("--consult-shadow", action="store_true",
                   help="A/B side-car: on every real consult, also run a Claude "
                        "Fable senior on the SAME input in a background thread and "
                        "record both replies to targets/<apex>/consults.jsonl for "
                        "side-by-side comparison (dashboard Consults tab). Never "
                        "feeds back into the hunt. Off by default.")
    p.add_argument("--consult-shadow-model", default="claude-fable-5",
                   help="model id for the consult shadow senior (default claude-fable-5).")
```

3h. In `main()`, build the runner in the non-mock branch. After `provider = _make_provider(...)` (line 1078), add:

```python
        consult_shadow = None
        if args.consult_shadow:
            from amaterasu.agent.consult_shadow import ShadowRunner
            apex_dir_shadow = out_base / resolve_apex_dir(args.apex, out_base)
            consult_shadow = ShadowRunner(
                apex_dir_shadow / "consults.jsonl",
                model=args.consult_shadow_model, mcp_config=bundle,
                allowed_tools=None, in_scope=in_scope)
```

In the `args.mock` branch (line 1050), add `consult_shadow = None` so the variable is always defined.

3i. Pass it into the `run(...)` call (line 1099-1105), appending:

```python
                   seed_surface=crawl_seed, session=sess,
                   consult_shadow=consult_shadow)
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_consult.py -v`
Expected: PASS (all existing tests + the 2 new ones)

Also run the full agent suite to confirm zero regressions in the pipeline:

Run: `python3 -m pytest agent/tests -q`
Expected: PASS (no regressions)

- [ ] **Step 5: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_consult.py
git commit -m "feat(consult): wire Fable shadow-senior into the hunt loop (off by default)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 6: Dashboard reader — parse_consults

**Files:**
- Modify: `dashboard/backend/reader.py`
- Test: `dashboard/backend/tests/test_reader.py`

**Interfaces:**
- Consumes: `amaterasu.agent.consult_shadow.parse_consults_records` (Task 3).
- Produces: `reader.parse_consults(targets_dir: Path, apex: str) -> list[dict]` (empty list when file absent).

- [ ] **Step 1: Write the failing test**

```python
# append to dashboard/backend/tests/test_reader.py
import json as _json
from amaterasu.dashboard.backend import reader


def test_parse_consults_merges_and_orders(tmp_path):
    apex_dir = tmp_path / "t.com"
    apex_dir.mkdir()
    (apex_dir / "state.json").write_text(_json.dumps({"name": "t.com", "subdomains": []}))
    lines = [
        {"consult_id": "t.com-0", "ts": "2026-07-07T00:00:00Z", "host": "t.com",
         "url": "https://t.com/x", "vuln_class": "ssrf",
         "deepseek": {"advice": {"assessment": "ds"}}, "fable": {"status": "pending"}},
        {"consult_id": "t.com-0", "kind": "fable_update",
         "fable": {"advice": {"assessment": "fb"}, "status": "ok"}},
    ]
    (apex_dir / "consults.jsonl").write_text("\n".join(_json.dumps(l) for l in lines) + "\n")
    pairs = reader.parse_consults(tmp_path, "t.com")
    assert len(pairs) == 1
    assert pairs[0]["deepseek"]["advice"]["assessment"] == "ds"
    assert pairs[0]["fable"]["advice"]["assessment"] == "fb"
    assert pairs[0]["fable"]["status"] == "ok"


def test_parse_consults_missing_file_is_empty(tmp_path):
    (tmp_path / "t.com").mkdir()
    assert reader.parse_consults(tmp_path, "t.com") == []
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest dashboard/backend/tests/test_reader.py -k consults -v`
Expected: FAIL with `AttributeError: module ... has no attribute 'parse_consults'`

- [ ] **Step 3: Write minimal implementation**

In `dashboard/backend/reader.py`, add the import at the top:

```python
from amaterasu.agent.consult_shadow import parse_consults_records
```

Add the function:

```python
def parse_consults(targets_dir: Path, apex: str) -> list[dict]:
    """Merged consult pairs (DeepSeek vs Fable) for the Consults panel. Empty
    when the run had no shadow enabled (no consults.jsonl)."""
    path = targets_dir / apex / "consults.jsonl"
    if not path.exists():
        return []
    records = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return parse_consults_records(records)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest dashboard/backend/tests/test_reader.py -k consults -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add dashboard/backend/reader.py dashboard/backend/tests/test_reader.py
git commit -m "feat(dashboard): reader.parse_consults — merged consult pairs

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 7: Dashboard backend route — GET /api/targets/{apex}/consults

**Files:**
- Modify: `dashboard/backend/main.py`
- Test: `dashboard/backend/tests/test_api.py`

**Interfaces:**
- Consumes: `reader.parse_consults` (Task 6).
- Produces: `GET /api/targets/{apex}/consults` → list of merged pairs.

- [ ] **Step 1: Write the failing test**

```python
# append to dashboard/backend/tests/test_api.py
import json as _json
from fastapi.testclient import TestClient
from amaterasu.dashboard.backend.main import create_app


def test_get_consults_returns_pairs(tmp_path):
    apex_dir = tmp_path / "t.com"
    apex_dir.mkdir()
    (apex_dir / "state.json").write_text(_json.dumps({"name": "t.com", "subdomains": []}))
    (apex_dir / "consults.jsonl").write_text("\n".join(_json.dumps(l) for l in [
        {"consult_id": "t.com-0", "ts": "2026-07-07T00:00:00Z", "host": "t.com",
         "deepseek": {"advice": {"assessment": "ds"}}, "fable": {"status": "pending"}},
        {"consult_id": "t.com-0", "kind": "fable_update",
         "fable": {"advice": {"assessment": "fb"}, "status": "ok"}},
    ]) + "\n")
    client = TestClient(create_app(targets_dir=tmp_path))
    res = client.get("/api/targets/t.com/consults")
    assert res.status_code == 200
    data = res.json()
    assert len(data) == 1
    assert data[0]["fable"]["advice"]["assessment"] == "fb"


def test_get_consults_empty_when_absent(tmp_path):
    apex_dir = tmp_path / "t.com"
    apex_dir.mkdir()
    (apex_dir / "state.json").write_text(_json.dumps({"name": "t.com", "subdomains": []}))
    client = TestClient(create_app(targets_dir=tmp_path))
    res = client.get("/api/targets/t.com/consults")
    assert res.status_code == 200
    assert res.json() == []
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest dashboard/backend/tests/test_api.py -k consults -v`
Expected: FAIL with 404 (route not defined)

- [ ] **Step 3: Write minimal implementation**

In `dashboard/backend/main.py`, add a route alongside the others (e.g. after `get_graph`, line 44):

```python
    @app.get("/api/targets/{apex}/consults")
    def get_consults(apex: str):
        return reader.parse_consults(targets_dir, apex)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest dashboard/backend/tests/test_api.py -k consults -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add dashboard/backend/main.py dashboard/backend/tests/test_api.py
git commit -m "feat(dashboard): GET /api/targets/{apex}/consults route

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 8: Frontend — consultDiff helper + Consults panel + tab wiring

**Files:**
- Create: `dashboard/frontend/src/consultDiff.js`
- Create: `dashboard/frontend/src/consultDiff.test.js`
- Create: `dashboard/frontend/src/screens/Consults.jsx`
- Modify: `dashboard/frontend/src/api.js`
- Modify: `dashboard/frontend/src/screens/TargetDetail.jsx`

**Interfaces:**
- Consumes: `GET /api/targets/{apex}/consults` (Task 7).
- Produces: `fetchConsults(apex)`; `consultDiff(pair)` → `{ confidenceDelta, nextProbeDiffers, fableStatus }`; a `<Consults apex={apex} />` React tab.

- [ ] **Step 1: Write the failing test**

```javascript
// dashboard/frontend/src/consultDiff.test.js
import { describe, it, expect } from 'vitest'
import { consultDiff } from './consultDiff'

describe('consultDiff', () => {
  it('computes confidence delta and next_probe difference', () => {
    const pair = {
      deepseek: { advice: { confidence: 0.6, next_probe: { request: 'GET /a' } } },
      fable: { status: 'ok', advice: { confidence: 0.8, next_probe: { request: 'GET /b' } } },
    }
    const d = consultDiff(pair)
    expect(d.confidenceDelta).toBeCloseTo(0.2)
    expect(d.nextProbeDiffers).toBe(true)
    expect(d.fableStatus).toBe('ok')
  })

  it('handles pending fable (no advice yet)', () => {
    const pair = { deepseek: { advice: { confidence: 0.5 } }, fable: { status: 'pending' } }
    const d = consultDiff(pair)
    expect(d.fableStatus).toBe('pending')
    expect(d.confidenceDelta).toBe(null)
    expect(d.nextProbeDiffers).toBe(false)
  })

  it('same next_probe -> not differing', () => {
    const pair = {
      deepseek: { advice: { next_probe: { request: 'GET /same' } } },
      fable: { status: 'ok', advice: { next_probe: { request: 'GET /same' } } },
    }
    expect(consultDiff(pair).nextProbeDiffers).toBe(false)
  })
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd dashboard/frontend && npx vitest run src/consultDiff.test.js`
Expected: FAIL — cannot resolve `./consultDiff`

- [ ] **Step 3: Write minimal implementation**

```javascript
// dashboard/frontend/src/consultDiff.js
// Pure comparison helpers for a merged consult pair (DeepSeek vs Fable).
export function consultDiff(pair) {
  const ds = (pair && pair.deepseek && pair.deepseek.advice) || {}
  const fb = (pair && pair.fable && pair.fable.advice) || {}
  const fableStatus = (pair && pair.fable && pair.fable.status) || 'pending'
  const ready = fableStatus === 'ok'

  const dsConf = typeof ds.confidence === 'number' ? ds.confidence : null
  const fbConf = typeof fb.confidence === 'number' ? fb.confidence : null
  const confidenceDelta =
    ready && dsConf !== null && fbConf !== null ? fbConf - dsConf : null

  const dsProbe = (ds.next_probe && ds.next_probe.request) || ''
  const fbProbe = (fb.next_probe && fb.next_probe.request) || ''
  const nextProbeDiffers = ready && !!dsProbe && !!fbProbe && dsProbe !== fbProbe

  return { confidenceDelta, nextProbeDiffers, fableStatus }
}
```

```javascript
// add to dashboard/frontend/src/api.js
export async function fetchConsults(apex) {
  const res = await fetch(`${BASE}/api/targets/${encodeURIComponent(apex)}/consults`)
  if (!res.ok) throw new Error(`fetchConsults failed: ${res.status}`)
  return res.json()
}
```

```jsx
// dashboard/frontend/src/screens/Consults.jsx
import { useEffect, useState } from 'react'
import { fetchConsults } from '../api'
import { consultDiff } from '../consultDiff'

function Advice({ advice }) {
  if (!advice || Object.keys(advice).length === 0)
    return <p className="text-slate-500 italic">no advice</p>
  return (
    <div className="text-sm space-y-2">
      {advice.assessment && <p><span className="text-slate-400">assessment:</span> {advice.assessment}</p>}
      {typeof advice.confidence === 'number' && <p><span className="text-slate-400">confidence:</span> {advice.confidence}</p>}
      {advice.next_probe && advice.next_probe.request && (
        <pre className="bg-slate-900 p-2 rounded overflow-x-auto">{advice.next_probe.request}</pre>
      )}
      {advice.stop_if && <p><span className="text-slate-400">stop_if:</span> {advice.stop_if}</p>}
    </div>
  )
}

function Reasoning({ text }) {
  const [open, setOpen] = useState(false)
  if (!text) return null
  return (
    <div className="mt-2">
      <button onClick={() => setOpen(!open)} className="text-cyan-400 text-xs">
        {open ? 'hide' : 'show'} reasoning
      </button>
      {open && <pre className="mt-1 text-xs text-slate-400 whitespace-pre-wrap">{text}</pre>}
    </div>
  )
}

export default function Consults({ apex }) {
  const [pairs, setPairs] = useState([])
  useEffect(() => {
    const load = () => fetchConsults(apex).then(setPairs).catch(() => {})
    load()
    const id = setInterval(load, 4000)
    return () => clearInterval(id)
  }, [apex])

  if (pairs.length === 0)
    return <p className="p-4 text-slate-400">No consults recorded. Run with <code>--consult-shadow</code> to compare seniors.</p>

  return (
    <div className="space-y-4">
      {pairs.map((p) => {
        const d = consultDiff(p)
        return (
          <div key={p.consult_id} className="border border-slate-800 rounded p-4">
            <div className="flex items-center gap-3 mb-3 text-sm">
              <span className="text-cyan-400">{p.host}</span>
              <span className="text-slate-500">{p.vuln_class}</span>
              {p.request && p.request.reason && <span className="text-slate-500">reason: {p.request.reason}</span>}
              {d.confidenceDelta !== null && <span className="text-amber-400">Δconf {d.confidenceDelta.toFixed(2)}</span>}
              {d.nextProbeDiffers && <span className="text-amber-400">next_probe differs</span>}
            </div>
            {p.request && (
              <div className="text-xs text-slate-400 mb-3">
                <div>signal: {p.request.signal}</div>
                <div>tried: {(p.request.tried || []).join(' · ')}</div>
              </div>
            )}
            <div className="grid grid-cols-2 gap-4">
              <div>
                <h4 className="text-slate-300 mb-1">DeepSeek</h4>
                <Advice advice={p.deepseek && p.deepseek.advice} />
                <Reasoning text={p.deepseek && p.deepseek.reasoning} />
              </div>
              <div>
                <h4 className="text-slate-300 mb-1">Fable {d.fableStatus !== 'ok' && <span className="text-slate-500">({d.fableStatus})</span>}</h4>
                <Advice advice={p.fable && p.fable.advice} />
                <Reasoning text={p.fable && p.fable.reasoning} />
              </div>
            </div>
          </div>
        )
      })}
    </div>
  )
}
```

In `dashboard/frontend/src/screens/TargetDetail.jsx`: import the panel and add the tab.

```jsx
import Consults from './Consults'
```

Change the Tabs list (line 33) to include `'Consults'`:

```jsx
      <Tabs tabs={['Hosts', 'Map', 'Flow', 'Logs', 'Findings', 'Consults', 'Credentials']} active={tab} onChange={setTab} />
```

Add the render branch (after the Findings branch, line 38):

```jsx
      {tab === 'Consults' && <Consults apex={apex} />}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd dashboard/frontend && npx vitest run src/consultDiff.test.js`
Expected: PASS (3 tests)

Then confirm the build compiles: `cd dashboard/frontend && npm run build`
Expected: build succeeds (Consults screen + import resolve).

- [ ] **Step 5: Commit**

```bash
git add dashboard/frontend/src/consultDiff.js dashboard/frontend/src/consultDiff.test.js \
        dashboard/frontend/src/screens/Consults.jsx dashboard/frontend/src/api.js \
        dashboard/frontend/src/screens/TargetDetail.jsx
git commit -m "feat(dashboard): Consults tab — DeepSeek vs Fable side-by-side compare

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Final verification

- [ ] Full backend + agent suite green:

Run: `python3 -m pytest agent/tests agent/deepseek/tests dashboard/backend/tests -q`
Expected: PASS, no regressions (existing `test_consult.py` untouched-behavior tests still pass — proves zero pipeline change).

- [ ] Frontend green + builds:

Run: `cd dashboard/frontend && npm test && npm run build`
Expected: PASS + successful build.

- [ ] Manual smoke (optional, real network): run a small hunt with `--consult-shadow` on a scoped target that triggers a consult, confirm `targets/<apex>/consults.jsonl` gets a DS record then a `fable_update`, and the dashboard Consults tab shows the pair.
