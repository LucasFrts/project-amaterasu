# eval-driven hunt reliability Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix the DeepSeek MCP bridge so `--burp off` is honored + slow allowed servers retry (unblocks the hunt), guarantee a clean reset per scored run, and expand the eval to per-vuln-class scenarios with a per-category scoreboard.

**Architecture:** Three parts on the existing eval harness + DeepSeek provider. Part 1 filters/retries at `agent/deepseek/mcp_bridge.py`. Part 2 hardens `eval/run_eval.py` reset. Part 3 reorganizes `eval/specs/` + `eval/manifest.py` + `eval/oracle_juiceshop.py` + `eval/scorecard.py` for per-category coverage.

**Tech Stack:** Python 3 stdlib; existing `amaterasu.agent.deepseek.*`, `amaterasu.agent.config`, `amaterasu.eval.*`.

## Global Constraints

- **Back-compat:** `McpBridge` with `allowed_tools=None` (the default / claude path / existing tests) must behave EXACTLY as today (build every server, no retry-count change beyond the new default). A test must prove the None path unchanged.
- **Impact stays solved-flag-gated** (merged oracle rule): expanded scenarios need only `{id, vuln_class, challenge_key}`; `endpoint_hint` is OPTIONAL (detect-stage only). `load_manifest` must stop requiring `endpoint_hint`.
- Server-skip is by NAME prefix so a filtered-out server (Burp under `--burp off`) is NEVER spawned (that is what stops the confirm-prompt + 30s timeout).
- Retry idempotency caveat: a retry re-issues the JSON-RPC; keep `MCP_CALL_RETRIES` low (default 2). Documented, bounded.
- Commit only explicit paths (never `git add -A`). Commit messages end with `Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>`. Run the touched package's suite before each commit.

---

## File Structure

```
agent/config.py                 # MODIFY: add MCP_CALL_RETRIES, MCP_RETRY_BACKOFF
agent/deepseek/mcp_bridge.py    # MODIFY: allowed_tools server/tool filter + retry/backoff + mcp_retry event
agent/deepseek/provider.py      # MODIFY: pass allowed_tools + event_log to McpBridge
eval/run_eval.py                # MODIFY: reset asserts 0-solved clean start
eval/manifest.py                # MODIFY: endpoint_hint optional; load a directory of specs
eval/specs/juice-shop/*.yaml    # NEW: per-category manifests (~52 ≤3★), generated
eval/gen_juiceshop_specs.py     # NEW: generator from a /api/Challenges snapshot
eval/oracle_juiceshop.py        # MODIFY: score_run entries carry vuln_class
eval/scorecard.py               # MODIFY: per-category impact-rate breakdown
```

---

## Task 1: MCP bridge honors `allowed_tools` (server/tool filter)

**Files:**
- Modify: `agent/deepseek/mcp_bridge.py`
- Modify: `agent/deepseek/provider.py`
- Test: `agent/deepseek/tests/test_mcp_bridge_filter.py`

**Interfaces:**
- `McpBridge(registry, *, env=None, spawn=None, allowed_tools=None, event_log=None)` — when `allowed_tools` is a list, a server is only spawned if ≥1 of its potential tools is allowed (decided by NAME prefix before spawn), and only allowed tools are exposed. `None` → build-all (unchanged).
- Produces module-level helpers `_server_allowed(server, allowed)` and `_tool_allowed(fq, allowed)`.

- [ ] **Step 1: Write the failing test** (`agent/deepseek/tests/test_mcp_bridge_filter.py`)

```python
from amaterasu.agent.deepseek.mcp_bridge import McpBridge, _server_allowed, _tool_allowed


class _FakeSession:
    def __init__(self, argv, **kw):
        self.argv = argv
        self.closed = False
    def list_tools(self):
        # server name is argv[0] here for the fake
        return [{"name": "send_http1_request"}, {"name": "get_proxy_http_history"}]
    def close(self): self.closed = True


def _reg():
    return {"mcpServers": {
        "burp": {"command": "burp", "args": []},
        "chrome": {"command": "chrome", "args": []},
    }}


def test_server_allowed_prefix_and_wildcard():
    assert _server_allowed("burp", ["mcp__burp__send_http1_request"]) is True
    assert _server_allowed("burp", ["mcp__chrome__*"]) is False
    assert _server_allowed("chrome", ["mcp__chrome__*"]) is True


def test_tool_allowed_exact_and_wildcard():
    assert _tool_allowed("mcp__chrome__navigate", ["mcp__chrome__*"]) is True
    assert _tool_allowed("mcp__replay__replay", ["mcp__replay__replay"]) is True
    assert _tool_allowed("mcp__burp__send_http1_request", ["mcp__chrome__*"]) is False


def test_burp_not_spawned_when_filtered_out():
    spawned = []
    def spawn(argv, **kw):
        spawned.append(argv[0]); return _FakeSession(argv, **kw)
    # allowed has chrome only -> burp server must never spawn
    b = McpBridge(_reg(), spawn=spawn, allowed_tools=["mcp__chrome__*"])
    assert "burp" not in spawned
    assert "chrome" in spawned
    assert not b.has("mcp__burp__send_http1_request")


def test_none_filter_builds_all():
    spawned = []
    def spawn(argv, **kw):
        spawned.append(argv[0]); return _FakeSession(argv, **kw)
    McpBridge(_reg(), spawn=spawn, allowed_tools=None)
    assert set(spawned) == {"burp", "chrome"}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/deepseek/tests/test_mcp_bridge_filter.py -v`
Expected: FAIL — `_server_allowed` undefined; `McpBridge` has no `allowed_tools` kwarg.

- [ ] **Step 3: Implement** in `agent/deepseek/mcp_bridge.py`

Add helpers above `class McpBridge`:
```python
def _tool_allowed(fq: str, allowed) -> bool:
    """fq like 'mcp__burp__send_http1_request'. allowed entries may be exact fq
    names or wildcard 'mcp__<server>__*'. Non-mcp entries (Bash(...)) never match."""
    if allowed is None:
        return True
    for pat in allowed:
        if pat == fq:
            return True
        if pat.endswith("__*") and fq.startswith(pat[:-1]):   # 'mcp__x__*' -> 'mcp__x__'
            return True
    return False


def _server_allowed(server: str, allowed) -> bool:
    """True if any allowed pattern targets this server (so we can skip spawning a
    fully-filtered-out server, e.g. burp under --burp off)."""
    if allowed is None:
        return True
    prefix = f"mcp__{server}__"
    return any(p.startswith(prefix) for p in allowed)
```

Change `McpBridge.__init__` signature + store the filter:
```python
    def __init__(self, registry: dict, *, env: dict | None = None,
                 spawn: Callable[[list[str]], object] | None = None,
                 allowed_tools=None, event_log=None):
        self._env = env if env is not None else dict(os.environ)
        self._spawn = spawn or McpStdioSession
        self._allowed = allowed_tools
        self._event_log = event_log
        self._sessions: dict[str, object] = {}
        self._index: dict[str, tuple[str, str]] = {}
        self._schemas: list[dict] = []
        self._build(registry.get("mcpServers", {}))
```

In `_build`, skip filtered-out servers before spawning, and only expose allowed tools:
```python
    def _build(self, servers: dict) -> None:
        for name, cfg in servers.items():
            if not _server_allowed(name, self._allowed):
                _log.info(f"mcp_bridge: skipping '{name}' (filtered out by allowed_tools)")
                continue
            argv = [cfg.get("command", "")] + list(cfg.get("args", []))
            resolved = [_resolve(t, self._env) for t in argv]
            if any(r is None for r in resolved) or not resolved[0]:
                _log.warning(f"mcp_bridge: skipping '{name}' (unresolved env/command)")
                continue
            try:
                session = self._spawn(resolved)
                tools = session.list_tools()
            except Exception as exc:
                _log.warning(f"mcp_bridge: skipping '{name}' ({exc})")
                continue
            self._sessions[name] = session
            for t in tools:
                fq = f"mcp__{name}__{t['name']}"
                if not _tool_allowed(fq, self._allowed):
                    continue
                self._index[fq] = (name, t["name"])
                self._schemas.append({
                    "type": "function",
                    "function": {
                        "name": fq,
                        "description": t.get("description", ""),
                        "parameters": t.get("inputSchema",
                                            {"type": "object", "properties": {}}),
                    },
                })
```

In `agent/deepseek/provider.py`, pass the filter + event_log when constructing the bridge:
```python
                self._bridge = McpBridge(registry, allowed_tools=allowed_tools,
                                         event_log=event_log)
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/deepseek/tests/test_mcp_bridge_filter.py -v`
Expected: PASS (4 passed)

- [ ] **Step 5: Regression + commit**

Run: `python3 -m pytest agent/deepseek/tests -q`
Expected: PASS.

```bash
git add agent/deepseek/mcp_bridge.py agent/deepseek/provider.py agent/deepseek/tests/test_mcp_bridge_filter.py
git commit -m "fix(deepseek): MCP bridge honors allowed_tools (--burp off drops burp)"
```

---

## Task 2: MCP bridge retry/backoff for slow allowed servers

**Files:**
- Modify: `agent/config.py` (add `MCP_CALL_RETRIES`, `MCP_RETRY_BACKOFF`)
- Modify: `agent/deepseek/mcp_bridge.py` (`McpBridge.call` retries)
- Test: `agent/deepseek/tests/test_mcp_bridge_retry.py`

**Interfaces:**
- `McpBridge.call(name, args)` retries a `TimeoutError`/transport error up to `MCP_CALL_RETRIES` times with exponential backoff (`MCP_RETRY_BACKOFF * 2**attempt`), emitting a `mcp_retry` event per retry, then returns the soft `ERROR: MCP call failed (...)`.

- [ ] **Step 1: Add config** (`agent/config.py`, after `MCP_CALL_TIMEOUT = 90`)

```python
MCP_CALL_RETRIES = 2           # bounded retries for a slow/transient MCP tool call
MCP_RETRY_BACKOFF = 1.0        # seconds; attempt N sleeps MCP_RETRY_BACKOFF * 2**(N-1)
```

- [ ] **Step 2: Write the failing test** (`agent/deepseek/tests/test_mcp_bridge_retry.py`)

```python
import amaterasu.agent.deepseek.mcp_bridge as mb


class _Emit:
    def __init__(self): self.events = []
    def emit(self, kind, **kw): self.events.append((kind, kw))


def _bridge_with(session, monkeypatch, event_log=None):
    monkeypatch.setattr(mb.time, "sleep", lambda *_: None)   # no real backoff wait
    b = mb.McpBridge.__new__(mb.McpBridge)
    b._allowed = None
    b._event_log = event_log
    b._sessions = {"x": session}
    b._index = {"mcp__x__t": ("x", "t")}
    return b


def test_retries_then_succeeds(monkeypatch):
    calls = {"n": 0}
    class S:
        def call_tool(self, tool, args):
            calls["n"] += 1
            if calls["n"] < 2:
                raise TimeoutError("slow")
            return "OK"
    emit = _Emit()
    b = _bridge_with(S(), monkeypatch, emit)
    assert b.call("mcp__x__t", {}) == "OK"
    assert calls["n"] == 2
    assert any(k == "mcp_retry" for k, _ in emit.events)


def test_retries_exhausted_soft_error(monkeypatch):
    class S:
        def call_tool(self, tool, args): raise TimeoutError("always slow")
    b = _bridge_with(S(), monkeypatch)
    out = b.call("mcp__x__t", {})
    assert out.startswith("ERROR: MCP call failed")
```

- [ ] **Step 3: Run test to verify it fails**

Run: `python3 -m pytest agent/deepseek/tests/test_mcp_bridge_retry.py -v`
Expected: FAIL — current `call` does not retry (single attempt) and emits no `mcp_retry`.

- [ ] **Step 4: Implement** — replace `McpBridge.call` in `agent/deepseek/mcp_bridge.py`

```python
    def call(self, name: str, args: dict) -> str:
        if name not in self._index:
            return f"ERROR: unknown MCP tool '{name}'"
        server, tool = self._index[name]
        from amaterasu.agent.config import MCP_CALL_RETRIES, MCP_RETRY_BACKOFF
        last = None
        for attempt in range(MCP_CALL_RETRIES + 1):
            try:
                return self._sessions[server].call_tool(tool, args)
            except Exception as exc:
                last = exc
                if attempt < MCP_CALL_RETRIES:
                    if self._event_log is not None:
                        self._event_log.emit("mcp_retry",
                                             detail={"server": server, "tool": tool,
                                                     "attempt": attempt + 1,
                                                     "reason": str(exc)[:120]})
                    time.sleep(MCP_RETRY_BACKOFF * (2 ** attempt))
        return f"ERROR: MCP call failed ({last})"
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `python3 -m pytest agent/deepseek/tests/test_mcp_bridge_retry.py -v`
Expected: PASS (2 passed)

- [ ] **Step 6: Regression + commit**

Run: `python3 -m pytest agent/deepseek/tests -q`
Expected: PASS.

```bash
git add agent/config.py agent/deepseek/mcp_bridge.py agent/deepseek/tests/test_mcp_bridge_retry.py
git commit -m "feat(deepseek): bounded retry/backoff + mcp_retry telemetry for slow MCP calls"
```

---

## Task 3: reset asserts a clean (0-solved) start

**Files:**
- Modify: `eval/run_eval.py` (`run_benchmark` asserts clean before pipeline; new `assert_clean` injected check)
- Test: `eval/tests/test_run_eval_wiring.py` (add a case)

**Interfaces:**
- `run_benchmark(..., fetch_challenges_fn, ...)` — after `reset_fn()` and before `run_pipeline_fn()`, call `fetch_challenges_fn()` and raise `RuntimeError("reset unclean: N challenges already solved")` if any `solved` is truthy.

- [ ] **Step 1: Write the failing test** (add to `eval/tests/test_run_eval_wiring.py`)

```python
import pytest
from amaterasu.eval.run_eval import run_benchmark


def test_run_benchmark_fails_on_unclean_reset(tmp_path):
    def noop(): pass
    ticks = iter([0.0, 1.0])
    with pytest.raises(RuntimeError, match="reset unclean"):
        run_benchmark(
            spec_path=SPEC, scope_dir=tmp_path/"s", source_clone=tmp_path/"c",
            agent_workdir=tmp_path/"w", out_dir=tmp_path/"r", date="2026-07-13",
            up_fn=noop, wait_healthy_fn=noop, reset_fn=noop, run_pipeline_fn=noop,
            fetch_challenges_fn=lambda: [{"name": "X", "solved": True}],  # dirty
            read_state_fn=lambda: {}, read_events_fn=lambda: [],
            read_report_fn=lambda: "", pipeline_sha="x", clock=lambda: next(ticks),
        )
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest eval/tests/test_run_eval_wiring.py::test_run_benchmark_fails_on_unclean_reset -v`
Expected: FAIL — no clean assertion; the benchmark proceeds.

- [ ] **Step 3: Implement** in `eval/run_eval.py` `run_benchmark`, after `reset_fn()` and before `start = clock()`:

```python
    reset_fn()
    _dirty = [c.get("name") for c in fetch_challenges_fn() if c.get("solved")]
    if _dirty:
        raise RuntimeError(f"reset unclean: {len(_dirty)} challenges already solved "
                           f"(e.g. {_dirty[:3]}) — aborting to avoid a stale score")
    start = clock()
    run_pipeline_fn()
```
(Note: `fetch_challenges_fn` is now called once for the clean-check and again after the pipeline for grading — that is intended; the second call captures the post-hunt solved set.)

Also add the production `main()` `reset_fn` a stronger recreate — change it from `restart` to a down/up recreate for a guaranteed fresh DB:
```python
    def reset_fn():
        subprocess.run(["docker", "compose", "-f", str(compose), "down"], check=True)
        subprocess.run(["docker", "compose", "-f", str(compose), "up", "-d"], check=True)
        wait_healthy_fn()
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest eval/tests/test_run_eval_wiring.py -v`
Expected: PASS (existing wiring test still green + the new one).

- [ ] **Step 5: Commit**

```bash
git add eval/run_eval.py eval/tests/test_run_eval_wiring.py
git commit -m "feat(eval): assert clean 0-solved reset before each scored run"
```

---

## Task 4: `load_manifest` — optional `endpoint_hint` + directory loading

**Files:**
- Modify: `eval/manifest.py`
- Test: `eval/tests/test_manifest.py` (add cases)

**Interfaces:**
- `endpoint_hint` removed from `_REQUIRED` (now optional).
- `load_manifest(path)` — if `path` is a directory, load + concatenate every `*.yaml` in it (sorted); if a file, unchanged.

- [ ] **Step 1: Write the failing tests** (add to `eval/tests/test_manifest.py`)

```python
def test_load_manifest_endpoint_hint_optional(tmp_path):
    f = tmp_path / "m.yaml"
    f.write_text("- id: a\n  vuln_class: xss\n  expected_phase: hunt\n"
                 "  challenge_key: DOM XSS\n", encoding="utf-8")
    entries = load_manifest(f)
    assert entries[0]["id"] == "a"
    assert "endpoint_hint" not in entries[0]


def test_load_manifest_directory_merges(tmp_path):
    d = tmp_path / "specs"; d.mkdir()
    (d / "xss.yaml").write_text("- id: x\n  vuln_class: xss\n  expected_phase: hunt\n"
                                "  challenge_key: DOM XSS\n", encoding="utf-8")
    (d / "injection.yaml").write_text("- id: i\n  vuln_class: injection\n  expected_phase: hunt\n"
                                      "  challenge_key: Login Admin\n", encoding="utf-8")
    entries = load_manifest(d)
    assert {e["id"] for e in entries} == {"x", "i"}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest eval/tests/test_manifest.py -v`
Expected: FAIL — `endpoint_hint` required; directory not handled.

- [ ] **Step 3: Implement** (`eval/manifest.py`)

```python
"""Load + validate the expected-vuln manifest (a file, or a directory of per-
category *.yaml). Read ONLY by the oracle/runner — never handed to the hunt agent."""
from __future__ import annotations

from pathlib import Path

import yaml

_REQUIRED = ("id", "vuln_class", "expected_phase", "challenge_key")


def _load_file(path: Path) -> list[dict]:
    entries = yaml.safe_load(path.read_text(encoding="utf-8")) or []
    if not isinstance(entries, list):
        raise ValueError(f"{path}: manifest must be a YAML list")
    for e in entries:
        missing = [k for k in _REQUIRED if k not in e]
        if missing:
            raise ValueError(f"manifest entry {e.get('id')!r} missing keys: {missing}")
    return entries


def load_manifest(path: str | Path) -> list[dict]:
    p = Path(path)
    if p.is_dir():
        out: list[dict] = []
        for f in sorted(p.glob("*.yaml")):
            out.extend(_load_file(f))
        return out
    return _load_file(p)
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest eval/tests/test_manifest.py -v`
Expected: PASS (existing + 2 new).

- [ ] **Step 5: Commit**

```bash
git add eval/manifest.py eval/tests/test_manifest.py
git commit -m "feat(eval): manifest endpoint_hint optional + per-category directory load"
```

---

## Task 5: per-category specs + generator + `vuln_class` on score entries

**Files:**
- Create: `eval/gen_juiceshop_specs.py`
- Create: `eval/specs/juice-shop/` (per-category `*.yaml`, generated)
- Modify: `eval/oracle_juiceshop.py` (`score_run` entries carry `vuln_class`)
- Modify: `eval/run_eval.py` (`spec_path` → the `eval/specs/juice-shop` directory)
- Test: `eval/tests/test_gen_specs.py`, and a `score_run` vuln_class assertion in `eval/tests/test_oracle_juiceshop.py`

**Interfaces:**
- Produces: `gen_specs(challenges: list[dict], *, max_stars: int = 3) -> dict[str, list[dict]]` — groups challenges (difficulty ≤ max_stars) by category into `{category_slug: [entry, ...]}`, each entry `{id, vuln_class, expected_phase: "hunt", challenge_key, difficulty}`.
- `score_run` entries gain `"vuln_class"` (from the manifest entry).

- [ ] **Step 1: Write the failing test** (`eval/tests/test_gen_specs.py`)

```python
from amaterasu.eval.gen_juiceshop_specs import gen_specs


def test_gen_specs_groups_by_category_and_filters_stars():
    ch = [
        {"name": "Login Admin", "category": "Injection", "difficulty": 2},
        {"name": "DOM XSS", "category": "XSS", "difficulty": 1},
        {"name": "Hard One", "category": "XSS", "difficulty": 5},
    ]
    out = gen_specs(ch, max_stars=3)
    assert set(out) == {"injection", "xss"}
    assert [e["challenge_key"] for e in out["xss"]] == ["DOM XSS"]      # 5★ dropped
    e = out["injection"][0]
    assert e["vuln_class"] == "injection" and e["expected_phase"] == "hunt"
    assert e["challenge_key"] == "Login Admin" and e["difficulty"] == 2
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest eval/tests/test_gen_specs.py -v`
Expected: FAIL — module missing.

- [ ] **Step 3: Implement** (`eval/gen_juiceshop_specs.py`)

```python
"""Generate per-vuln-class Juice Shop manifests from a /api/Challenges snapshot.
Impact is solved-flag-gated, so an entry needs only id/vuln_class/challenge_key;
endpoint_hint is optional and hand-added later. Run:
    python3 -m amaterasu.eval.gen_juiceshop_specs   # writes eval/specs/juice-shop/*.yaml
"""
from __future__ import annotations

import json
import re
import urllib.request
from pathlib import Path

import yaml

_HERE = Path(__file__).resolve().parent


def _slug(cat: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", cat.lower()).strip("-")


def _id(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def gen_specs(challenges: list[dict], *, max_stars: int = 3) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for c in challenges:
        if int(c.get("difficulty", 99)) > max_stars:
            continue
        cat = c.get("category", "misc")
        entry = {"id": _id(c["name"]), "vuln_class": _slug(cat),
                 "expected_phase": "hunt", "challenge_key": c["name"],
                 "difficulty": int(c.get("difficulty", 0))}
        out.setdefault(_slug(cat), []).append(entry)
    return out


def main() -> int:
    base = "http://localhost:3000"
    data = json.loads(urllib.request.urlopen(base + "/api/Challenges", timeout=10).read())["data"]
    specs = gen_specs(data, max_stars=3)
    out_dir = _HERE / "specs" / "juice-shop"
    out_dir.mkdir(parents=True, exist_ok=True)
    for slug, entries in sorted(specs.items()):
        (out_dir / f"{slug}.yaml").write_text(
            yaml.safe_dump(entries, sort_keys=False), encoding="utf-8")
    total = sum(len(v) for v in specs.values())
    print(f"wrote {len(specs)} category files, {total} challenges to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest eval/tests/test_gen_specs.py -v`
Expected: PASS (1 passed)

- [ ] **Step 5: Generate the real per-category specs (target must be up)**

Bring up: `docker compose -f eval/targets/docker-compose.yml up -d` (wait healthy).
Run (repo PARENT dir): `python3 -m amaterasu.eval.gen_juiceshop_specs`
Expected: `wrote 15 category files, ~52 challenges to .../eval/specs/juice-shop`.
Then `docker compose -f eval/targets/docker-compose.yml down`.

- [ ] **Step 6: `score_run` carries `vuln_class`; runner points at the directory**

In `eval/oracle_juiceshop.py` `score_run`, add `vuln_class` to each entry dict:
```python
        entries.append({"id": entry["id"], "vuln_class": entry.get("vuln_class"),
                        "stage": stage, "points": pts, "impact": exp})
```
Add a focused test in `eval/tests/test_oracle_juiceshop.py`:
```python
def test_score_run_entries_carry_vuln_class():
    manifest = [{"id": "a", "vuln_class": "xss", "expected_phase": "hunt",
                 "challenge_key": "DOM XSS"}]
    res = score_run(manifest, {"suspected": [], "candidates": [], "confirmed": []},
                    [], [{"name": "DOM XSS", "solved": True}], "")
    assert res["entries"][0]["vuln_class"] == "xss"
```
In `eval/run_eval.py` `main()`, change `spec_path` from the single file to the directory:
```python
        spec_path=_HERE / "specs" / "juice-shop",
```
(the removed `juice-shop.yaml` single file is superseded by the directory; delete it in this task's commit.)

- [ ] **Step 7: Run the eval suite**

Run: `python3 -m pytest eval/tests -q`
Expected: PASS.

- [ ] **Step 8: Commit**

```bash
git add eval/gen_juiceshop_specs.py eval/specs/juice-shop eval/oracle_juiceshop.py \
        eval/run_eval.py eval/tests/test_gen_specs.py eval/tests/test_oracle_juiceshop.py
git rm eval/specs/juice-shop.yaml
git commit -m "feat(eval): per-category Juice Shop specs (~52 ≤3★) + vuln_class on scores"
```

---

## Task 6: scorecard per-category breakdown

**Files:**
- Modify: `eval/scorecard.py`
- Test: `eval/tests/test_scorecard.py` (add a case)

**Interfaces:**
- `build_scorecard(...)` adds `by_category: {vuln_class: {"impact_rate": float, "exploited": int, "total": int}}` computed from `score["entries"]`.
- `render_markdown` renders a per-category table.

- [ ] **Step 1: Write the failing test** (add to `eval/tests/test_scorecard.py`)

```python
def test_scorecard_per_category_breakdown():
    score = {
        "entries": [
            {"id": "a", "vuln_class": "xss", "stage": "exploit", "points": 3, "impact": True},
            {"id": "b", "vuln_class": "xss", "stage": "none", "points": 0, "impact": False},
            {"id": "c", "vuln_class": "injection", "stage": "none", "points": 0, "impact": False},
        ],
        "points": 3, "max_points": 18, "impact_rate": 1/3, "false_positives": 0,
    }
    sc = build_scorecard(score=score, events=[], target="juice-shop",
                         pipeline_sha="x", wall_seconds=1.0)
    assert sc["by_category"]["xss"] == {"impact_rate": 0.5, "exploited": 1, "total": 2}
    assert sc["by_category"]["injection"] == {"impact_rate": 0.0, "exploited": 0, "total": 1}
    md = render_markdown(sc)
    assert "xss" in md and "injection" in md
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest eval/tests/test_scorecard.py -v`
Expected: FAIL — `by_category` missing.

- [ ] **Step 3: Implement** (`eval/scorecard.py`)

In `build_scorecard`, before the return, compute the breakdown:
```python
    by_cat: dict[str, dict] = {}
    for e in score["entries"]:
        c = e.get("vuln_class") or "?"
        b = by_cat.setdefault(c, {"exploited": 0, "total": 0})
        b["total"] += 1
        if e["impact"]:
            b["exploited"] += 1
    for c, b in by_cat.items():
        b["impact_rate"] = (b["exploited"] / b["total"]) if b["total"] else 0.0
```
Add `"by_category": by_cat,` to the returned dict.

In `render_markdown`, after the existing entries table, append a category table:
```python
    if sc.get("by_category"):
        lines += ["", "| vuln class | impact-rate | exploited/total |",
                  "|---|---|---|"]
        for c, b in sorted(sc["by_category"].items()):
            lines.append(f"| {c} | {b['impact_rate']*100:.0f}% | {b['exploited']}/{b['total']} |")
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest eval/tests/test_scorecard.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add eval/scorecard.py eval/tests/test_scorecard.py
git commit -m "feat(eval): per-vuln-class impact-rate breakdown in the scorecard"
```

---

## Task 7: live re-baseline (controller-run, validates Part 1 + produces per-category board)

**Files:** none (a live run + committed scorecard).

- [ ] **Step 1: Full suite green**

Run: `python3 -m pytest {agent,arsenal,rag,plugin,eval}/tests -q`
Expected: PASS.

- [ ] **Step 2: Bring up target**

`docker compose -f eval/targets/docker-compose.yml up -d`, wait healthy.

- [ ] **Step 3: Live re-baseline (PATH-prioritized so host-exec uses PD tools)**

Run (repo PARENT dir):
`PATH=/home/lucas/gopath/bin:$PATH python3 -m amaterasu.eval.run_eval juice-shop --sha $(git -C amaterasu rev-parse --short HEAD)`
Expected: recon/fingerprint/triage/hunt run; **no Burp MCP session** in the run (Part 1 — grep the run log / telemetry for `mcp__burp` → none, and no ktor 30s timeouts); scorecard `eval/results/<date>-juice-shop.{json,md}` with a per-category breakdown. Compare aggregate impact-rate vs the 8% baseline. Tear down after.

- [ ] **Step 4: Commit the new scorecard**

```bash
git add eval/results/*juice-shop*.json eval/results/*juice-shop*.md
git commit -m "chore(eval): per-category baseline after MCP-filter fix"
```

---

## Self-Review

- Part 1: server-skip by name (burp never spawned when filtered), tool filter, retry/backoff + telemetry, back-compat None path — Tasks 1-2, tests assert burp-not-spawned + None-builds-all + retry + soft-error. ✓
- Part 2: clean-reset assertion fails the run on stale solved — Task 3. ✓
- Part 3: endpoint_hint optional + dir load (T4), generator + ~52 ≤3★ + vuln_class on scores (T5), per-category scorecard (T6). ✓
- Impact stays solved-flag-gated (entries use `impact=exp` from the merged oracle). ✓
- Live validation of the burp-absence + per-category board — Task 7. ✓
- No placeholders; every code step has full code + a negative/back-compat test. ✓
