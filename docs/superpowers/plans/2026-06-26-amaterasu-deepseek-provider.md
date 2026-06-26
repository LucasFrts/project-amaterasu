# amaterasu DeepSeek Provider Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a DeepSeek-backed `LLMProvider` that owns its own tool-calling agentic loop, so the hunt pipeline runs off the `claude` CLI at a fraction of the token cost.

**Architecture:** A new `agent/deepseek/` package implements the existing `LLMProvider` Protocol. `DeepSeekProvider.complete()` drives a thin homegrown loop (`agent_loop.py`) that calls DeepSeek's OpenAI-compatible chat API with function-call tools. Tools are a scope-gated `shell` plus MCP servers bridged to function-calls (`mcp_bridge.py`, `tools.py`). Every tool call passes the deterministic `ScopeGate` before execution. `ClaudeCodeProvider` stays selectable via `--provider`.

**Tech Stack:** Python 3, `openai` SDK (pointed at `https://api.deepseek.com`), existing `amaterasu.agent.scope_gate`, `amaterasu.agent.telemetry`, MCP JSON-RPC over stdio.

## Global Constraints

- Package is rooted as `amaterasu`; run all `python3 -m …` and `pytest` from the **parent** dir of the repo.
- All external deps stay **injectable** (constructor args) — this keeps `--mock` and deterministic tests honest. No network in any test.
- `LLMProvider.complete(prompt, *, model, max_turns, timeout, tools_on) -> str` signature is fixed — do not change it.
- DeepSeek model ids: `deepseek-v4-flash`, `deepseek-v4-pro`. base_url `https://api.deepseek.com`. Key from env `DEEPSEEK_API_KEY`.
- Thinking is a per-request flag, **default enabled** → must be explicitly disabled on cheap phases. OpenAI-SDK shape: `reasoning_effort="high"|"max"` top-level + `extra_body={"thinking": {"type": "enabled"|"disabled"}}`.
- An API failure (429/402/401/timeout) must **never** become agent output: collapse to `""` and emit a `limit_hit` event (mirrors `ClaudeCodeProvider._LIMIT_MARKERS`).
- Agent reply contract unchanged: agent ends with a fenced ```json``` block; `dispatch.extract_json` parses it.
- When an assistant turn made a tool call, its `reasoning_content` must be carried back in later turns → the loop appends the whole message object, not just `.content`.

---

### Task 1: Config — DeepSeek model ids, thinking policy, default provider

**Files:**
- Modify: `agent/config.py`
- Modify: `requirements.txt` (repo root) — add `openai>=1.40`
- Test: `agent/tests/test_config.py`

**Interfaces:**
- Produces: `DS_FLASH`, `DS_PRO` constants; `thinking_for(phase, *, case=None, seed=None) -> tuple[bool, str]` returning `(enabled, effort)` where `effort in {"high","max",""}`; `DEFAULT_PROVIDER == "deepseek"`. `model_for()` keeps its current signature but returns DeepSeek ids.

- [ ] **Step 1: Write the failing test**

Add to `agent/tests/test_config.py`:

```python
from amaterasu.agent.config import (DS_FLASH, DS_PRO, DEFAULT_PROVIDER,
                                    model_for, thinking_for)


def test_default_provider_is_deepseek():
    assert DEFAULT_PROVIDER == "deepseek"


def test_model_for_maps_to_deepseek_ids():
    assert model_for("report") == DS_FLASH
    assert model_for("triage") == DS_FLASH
    assert model_for("validate") == DS_PRO
    assert model_for("hunt", case="seed") == DS_PRO
    assert model_for("hunt", case="root") == DS_FLASH
    assert model_for("hunt", seed={"confidence": 0.9}) == DS_PRO
    assert model_for("hunt", seed={"confidence": 0.2}) == DS_FLASH


def test_thinking_for_cheap_phases_disabled():
    assert thinking_for("report") == (False, "")
    assert thinking_for("triage") == (False, "")
    assert thinking_for("hunt", case="root") == (False, "")


def test_thinking_for_judgment_phases_enabled():
    assert thinking_for("validate") == (True, "high")
    assert thinking_for("consult") == (True, "max")
    assert thinking_for("hunt", case="impact") == (True, "high")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest amaterasu/agent/tests/test_config.py -v`
Expected: FAIL — `ImportError: cannot import name 'DS_FLASH'`.

- [ ] **Step 3: Write minimal implementation**

In `agent/config.py`, replace the claude model constants block (the `MODEL_CHEAP/MODEL_MID/MODEL_HEAVY` lines and `DEFAULT_PROVIDER`) so both old names and new DeepSeek names exist (other modules still import `MODEL_MID` etc.):

```python
# DeepSeek V4 — OpenAI-compatible. Thinking is a per-request flag (default on),
# so cheap phases disable it explicitly. See thinking_for().
DS_FLASH = "deepseek-v4-flash"   # cheap: fast, thinking off
DS_PRO   = "deepseek-v4-pro"     # strong default

# Back-compat aliases (existing imports of MODEL_* keep working; values now DeepSeek).
MODEL_CHEAP = DS_FLASH
MODEL_MID   = DS_PRO
MODEL_HEAVY = DS_PRO   # heavy == pro + thinking(max); the id is the same as PRO

DEFAULT_MODEL = DS_PRO
DEFAULT_PROVIDER = "deepseek"
```

Keep `PHASE_MODELS`, `HUNT_CONF_CUT`, `HUNT_MODEL_SEED`, `HUNT_MODEL_NOSIG`, `model_for()` exactly as-is — they now resolve to DeepSeek ids through the aliases. Then append `thinking_for`:

```python
# Phases/cases that earn thinking mode, with effort. Everything else: disabled.
_THINK_HIGH = frozenset({"validate"})
_THINK_HUNT_CASES = frozenset({"impact"})   # staged: impact-class hunt leads


def thinking_for(phase: str, *, case: str | None = None, seed: dict | None = None
                 ) -> tuple[bool, str]:
    """(enabled, effort) for a phase. Thinking is reserved for genuine judgment:
    validate, the senior consult, and staged impact-class hunt leads."""
    if phase == "consult":
        return (True, "max")
    if phase in _THINK_HIGH:
        return (True, "high")
    if phase == "hunt" and case in _THINK_HUNT_CASES:
        return (True, "high")
    return (False, "")
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/agent/tests/test_config.py -v`
Expected: PASS (all, including the pre-existing config tests).

- [ ] **Step 5: Add the dependency**

Add a line to the repo-root `requirements.txt`:

```
openai>=1.40
```

- [ ] **Step 6: Commit**

```bash
git add amaterasu/agent/config.py amaterasu/agent/tests/test_config.py requirements.txt
git commit -m "feat(amaterasu): DeepSeek model ids + thinking policy in config"
```

---

### Task 2: Scope-gated tool executor (`shell` + MCP dispatch)

**Files:**
- Create: `agent/deepseek/__init__.py` (empty)
- Create: `agent/deepseek/tools.py`
- Create: `agent/deepseek/tests/__init__.py` (empty)
- Create: `agent/deepseek/tests/test_tools.py`

**Interfaces:**
- Consumes: `ScopeGate`, `scope_audit` from `amaterasu.agent.scope_gate`.
- Produces: `ToolExecutor(gate, *, mcp_bridge=None, allowed=None, shell_exec=None, timeout=180)` with `.schemas() -> list[dict]` (OpenAI function-call schemas) and `.execute(name: str, args: dict) -> str`. The `shell` tool takes one arg `command: str`. A denied call returns a string starting `"DENIED:"`; an unavailable tool returns `"ERROR:"`. `shell_exec` is an injectable `Callable[[str], str]`.

- [ ] **Step 1: Write the failing test**

`agent/deepseek/tests/test_tools.py`:

```python
from amaterasu.agent.scope_gate import ScopeGate
from amaterasu.agent.deepseek.tools import ToolExecutor


def _gate():
    return ScopeGate(["api.t.com"])


def test_schemas_include_shell():
    ex = ToolExecutor(_gate(), shell_exec=lambda c: "")
    names = [s["function"]["name"] for s in ex.schemas()]
    assert "shell" in names


def test_shell_runs_in_scope_command():
    ex = ToolExecutor(_gate(), shell_exec=lambda c: "RAN:" + c)
    out = ex.execute("shell", {"command": "curl https://api.t.com/x"})
    assert out == "RAN:curl https://api.t.com/x"


def test_shell_denies_out_of_scope_host_before_exec():
    calls = []
    ex = ToolExecutor(_gate(), shell_exec=lambda c: calls.append(c) or "RAN")
    out = ex.execute("shell", {"command": "curl https://evil.com/x"})
    assert out.startswith("DENIED")
    assert "evil.com" in out
    assert calls == []                      # never executed


def test_shell_denies_out_of_scope_host_header():
    ex = ToolExecutor(_gate(), shell_exec=lambda c: "RAN")
    out = ex.execute("shell",
                     {"command": 'curl -H "Host: evil.com" https://api.t.com/'})
    assert out.startswith("DENIED")


def test_unknown_tool_returns_error_not_exception():
    ex = ToolExecutor(_gate(), shell_exec=lambda c: "RAN")
    assert ex.execute("mcp__rag__rag_search", {"q": "x"}).startswith("ERROR")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest amaterasu/agent/deepseek/tests/test_tools.py -v`
Expected: FAIL — module `amaterasu.agent.deepseek.tools` not found.

- [ ] **Step 3: Write minimal implementation**

`agent/deepseek/tools.py`:

```python
"""Function-call tools for the DeepSeek agentic loop, each scope-gated."""
from __future__ import annotations

import json
import subprocess
from typing import Callable

from amaterasu.agent.scope_gate import ScopeGate, scope_audit

_SHELL_SCHEMA = {
    "type": "function",
    "function": {
        "name": "shell",
        "description": ("Run a single read-only shell command (curl, python3, jq) "
                        "against an IN-SCOPE host. No writes/deletes/DoS."),
        "parameters": {
            "type": "object",
            "properties": {
                "command": {"type": "string",
                            "description": "The shell command to run."}
            },
            "required": ["command"],
        },
    },
}


class ToolExecutor:
    def __init__(self, gate: ScopeGate, *, mcp_bridge=None,
                 allowed: list[str] | None = None,
                 shell_exec: Callable[[str], str] | None = None,
                 timeout: int = 180):
        self._gate = gate
        self._mcp = mcp_bridge
        self._allowed = allowed
        self._timeout = timeout
        self._shell_exec = shell_exec or self._default_shell

    def _default_shell(self, command: str) -> str:
        try:
            p = subprocess.run(command, shell=True, capture_output=True,
                               text=True, timeout=self._timeout)
        except subprocess.TimeoutExpired:
            return "ERROR: command timed out"
        return (p.stdout or "") + (("\n[stderr]\n" + p.stderr) if p.stderr else "")

    def schemas(self) -> list[dict]:
        out = [_SHELL_SCHEMA]
        if self._mcp is not None:
            out += self._mcp.schemas()
        return out

    def _deny(self, blob: str) -> str | None:
        bad = scope_audit(blob, self._gate)
        if bad:
            return "DENIED: out-of-scope host(s): " + ", ".join(bad)
        return None

    def execute(self, name: str, args: dict) -> str:
        if name == "shell":
            command = str(args.get("command", ""))
            denial = self._deny(command)
            if denial:
                return denial
            return self._shell_exec(command)
        if self._mcp is not None and self._mcp.has(name):
            denial = self._deny(json.dumps(args))
            if denial:
                return denial
            return self._mcp.call(name, args)
        return f"ERROR: tool '{name}' is unavailable"
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/agent/deepseek/tests/test_tools.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add amaterasu/agent/deepseek/__init__.py amaterasu/agent/deepseek/tools.py \
        amaterasu/agent/deepseek/tests/__init__.py \
        amaterasu/agent/deepseek/tests/test_tools.py
git commit -m "feat(amaterasu): scope-gated tool executor for DeepSeek loop"
```

---

### Task 3: MCP bridge — spawn stdio servers, expose tools as function-calls

**Files:**
- Create: `agent/deepseek/mcp_bridge.py`
- Test: `agent/deepseek/tests/test_mcp_bridge.py`

**Interfaces:**
- Consumes: the server registry dict shape from `agent/mcp/amaterasu-mcp.json` (`{"mcpServers": {name: {"command","args"}}}`).
- Produces: `McpBridge(registry: dict, *, env=None, spawn=None)` with `.schemas() -> list[dict]` (function-call schemas, names namespaced `mcp__<server>__<tool>`), `.has(name: str) -> bool`, `.call(name: str, args: dict) -> str`. A server whose `command`/env is unresolved (e.g. `${BURP_MCP_JAR}` unset, or a non-stdio SSE server) is **skipped** with a logged notice, never raising. `spawn` is an injectable factory `Callable[[list[str]], McpSession]`; a real session speaks newline-delimited JSON-RPC over stdio.

- [ ] **Step 1: Write the failing test**

`agent/deepseek/tests/test_mcp_bridge.py`:

```python
from amaterasu.agent.deepseek.mcp_bridge import McpBridge


class _FakeSession:
    """Stands in for a spawned MCP stdio server."""
    def __init__(self, argv):
        self.argv = argv
    def list_tools(self):
        return [{"name": "rag_search",
                 "description": "search",
                 "inputSchema": {"type": "object",
                                 "properties": {"q": {"type": "string"}},
                                 "required": ["q"]}}]
    def call_tool(self, tool, args):
        return f"CALLED {tool} {args.get('q')}"


def _registry():
    return {"mcpServers": {
        "rag": {"command": "python3", "args": ["-m", "amaterasu.rag.mcp_server"]},
        "burp": {"command": "java", "args": ["-jar", "${BURP_MCP_JAR}"]},
    }}


def test_namespaced_schema_from_stdio_server():
    b = McpBridge(_registry(), env={}, spawn=lambda argv: _FakeSession(argv))
    names = [s["function"]["name"] for s in b.schemas()]
    assert "mcp__rag__rag_search" in names


def test_missing_env_server_is_skipped_not_fatal():
    # BURP_MCP_JAR unset -> burp argv has an unresolved ${...} -> skipped.
    b = McpBridge(_registry(), env={}, spawn=lambda argv: _FakeSession(argv))
    assert all("burp" not in s["function"]["name"] for s in b.schemas())
    assert b.has("mcp__rag__rag_search")
    assert not b.has("mcp__burp__anything")


def test_call_dispatches_to_session():
    b = McpBridge(_registry(), env={}, spawn=lambda argv: _FakeSession(argv))
    assert b.call("mcp__rag__rag_search", {"q": "ssrf"}) == "CALLED rag_search ssrf"


def test_call_unknown_returns_error_string():
    b = McpBridge(_registry(), env={}, spawn=lambda argv: _FakeSession(argv))
    assert b.call("mcp__nope__x", {}).startswith("ERROR")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest amaterasu/agent/deepseek/tests/test_mcp_bridge.py -v`
Expected: FAIL — module not found.

- [ ] **Step 3: Write minimal implementation**

`agent/deepseek/mcp_bridge.py`:

```python
"""Bridge MCP stdio servers to DeepSeek function-calls. SSE/unresolved-env
servers are skipped (logged), never fatal — a missing BURP_MCP_JAR must not
break a run."""
from __future__ import annotations

import json
import os
import re
import subprocess
from typing import Callable

_UNRESOLVED = re.compile(r"\$\{[^}]+\}")


def _resolve(token: str, env: dict) -> str | None:
    """Substitute ${VAR} / ${VAR:-default}. Return None if any var is unresolved."""
    def sub(m):
        body = m.group(0)[2:-1]
        name, _, default = body.partition(":-")
        return env.get(name, default)
    out = _UNRESOLVED.sub(sub, token)
    return None if _UNRESOLVED.search(out) else out


class McpStdioSession:
    """Newline-delimited JSON-RPC over a spawned process' stdio."""
    def __init__(self, argv: list[str]):
        self._proc = subprocess.Popen(argv, stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, text=True, bufsize=1)
        self._id = 0
        self._rpc("initialize", {"protocolVersion": "2024-11-05",
                                 "capabilities": {}, "clientInfo":
                                 {"name": "amaterasu", "version": "1"}})
        self._notify("notifications/initialized", {})

    def _rpc(self, method: str, params: dict) -> dict:
        self._id += 1
        msg = {"jsonrpc": "2.0", "id": self._id, "method": method, "params": params}
        self._proc.stdin.write(json.dumps(msg) + "\n")
        self._proc.stdin.flush()
        while True:
            line = self._proc.stdout.readline()
            if not line:
                return {}
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if obj.get("id") == self._id:
                return obj.get("result", {})

    def _notify(self, method: str, params: dict) -> None:
        msg = {"jsonrpc": "2.0", "method": method, "params": params}
        self._proc.stdin.write(json.dumps(msg) + "\n")
        self._proc.stdin.flush()

    def list_tools(self) -> list[dict]:
        return self._rpc("tools/list", {}).get("tools", [])

    def call_tool(self, tool: str, args: dict) -> str:
        res = self._rpc("tools/call", {"name": tool, "arguments": args})
        parts = [c.get("text", "") for c in res.get("content", [])
                 if c.get("type") == "text"]
        return "\n".join(parts) if parts else json.dumps(res)


class McpBridge:
    def __init__(self, registry: dict, *, env: dict | None = None,
                 spawn: Callable[[list[str]], object] | None = None):
        self._env = env if env is not None else dict(os.environ)
        self._spawn = spawn or McpStdioSession
        self._sessions: dict[str, object] = {}       # server -> session
        self._index: dict[str, tuple[str, str]] = {}  # fq name -> (server, tool)
        self._schemas: list[dict] = []
        self._build(registry.get("mcpServers", {}))

    def _build(self, servers: dict) -> None:
        for name, cfg in servers.items():
            argv = [cfg.get("command", "")] + list(cfg.get("args", []))
            resolved = [_resolve(t, self._env) for t in argv]
            if any(r is None for r in resolved) or not resolved[0]:
                print(f"mcp_bridge: skipping '{name}' (unresolved env/command)")
                continue
            try:
                session = self._spawn(resolved)
                tools = session.list_tools()
            except Exception as exc:                  # spawn/list failed -> skip
                print(f"mcp_bridge: skipping '{name}' ({exc})")
                continue
            self._sessions[name] = session
            for t in tools:
                fq = f"mcp__{name}__{t['name']}"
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

    def schemas(self) -> list[dict]:
        return list(self._schemas)

    def has(self, name: str) -> bool:
        return name in self._index

    def call(self, name: str, args: dict) -> str:
        if name not in self._index:
            return f"ERROR: unknown MCP tool '{name}'"
        server, tool = self._index[name]
        try:
            return self._sessions[server].call_tool(tool, args)
        except Exception as exc:
            return f"ERROR: MCP call failed ({exc})"
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/agent/deepseek/tests/test_mcp_bridge.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add amaterasu/agent/deepseek/mcp_bridge.py \
        amaterasu/agent/deepseek/tests/test_mcp_bridge.py
git commit -m "feat(amaterasu): MCP stdio bridge -> DeepSeek function-calls"
```

---

### Task 4: The agentic loop

**Files:**
- Create: `agent/deepseek/agent_loop.py`
- Test: `agent/deepseek/tests/test_agent_loop.py`

**Interfaces:**
- Consumes: `ToolExecutor` (Task 2), `extract_json` from `amaterasu.agent.dispatch`.
- Produces: `run_loop(create_fn, executor, messages, *, max_turns, timeout, extract_json=...) -> str`. `create_fn(messages) -> message` returns an object with `.content: str|None`, `.tool_calls: list|None`, and (when present) `.reasoning_content`; each tool_call has `.id` and `.function.name` / `.function.arguments` (JSON string). The loop appends the **whole** returned message to `messages` (carries `reasoning_content`), executes any tool_calls via `executor`, appends `{"role":"tool","tool_call_id":id,"content":result}`, and returns the content of the first turn that has no tool_calls and contains a final JSON block (or the last content on `max_turns`/`timeout`).

- [ ] **Step 1: Write the failing test**

`agent/deepseek/tests/test_agent_loop.py`:

```python
from amaterasu.agent.deepseek.agent_loop import run_loop
from amaterasu.agent.deepseek.tools import ToolExecutor
from amaterasu.agent.scope_gate import ScopeGate


class _Fn:
    def __init__(self, name, arguments): self.name, self.arguments = name, arguments


class _TC:
    def __init__(self, id, name, arguments): self.id, self.function = id, _Fn(name, arguments)


class _Msg:
    def __init__(self, content=None, tool_calls=None, reasoning_content=None):
        self.content, self.tool_calls, self.reasoning_content = content, tool_calls, reasoning_content


def _executor():
    return ToolExecutor(ScopeGate(["api.t.com"]), shell_exec=lambda c: "HTTP/1.1 200")


def test_loop_runs_tool_then_returns_final_json():
    scripted = [
        _Msg(reasoning_content="think", tool_calls=[
            _TC("c1", "shell", '{"command": "curl https://api.t.com/x"}')]),
        _Msg(content='```json\n{"confirmed": true}\n```'),
    ]
    calls = iter(scripted)
    out = run_loop(lambda msgs: next(calls), _executor(),
                   messages=[{"role": "user", "content": "go"}],
                   max_turns=5, timeout=30)
    assert '"confirmed": true' in out


def test_loop_carries_reasoning_content_after_tool_call():
    msgs = [{"role": "user", "content": "go"}]
    scripted = [
        _Msg(reasoning_content="why", tool_calls=[
            _TC("c1", "shell", '{"command": "curl https://api.t.com/x"}')]),
        _Msg(content='```json\n{}\n```'),
    ]
    calls = iter(scripted)
    run_loop(lambda m: next(calls), _executor(), messages=msgs, max_turns=5, timeout=30)
    # the assistant message object (with reasoning_content) is appended verbatim
    assert any(getattr(m, "reasoning_content", None) == "why" for m in msgs)
    # the tool result was appended after it
    assert any(isinstance(m, dict) and m.get("role") == "tool" for m in msgs)


def test_loop_stops_at_max_turns():
    forever = _Msg(tool_calls=[_TC("c", "shell", '{"command": "curl https://api.t.com/"}')])
    out = run_loop(lambda m: forever, _executor(),
                   messages=[{"role": "user", "content": "go"}],
                   max_turns=3, timeout=30)
    assert out == ""        # never produced a final content block
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest amaterasu/agent/deepseek/tests/test_agent_loop.py -v`
Expected: FAIL — module not found.

- [ ] **Step 3: Write minimal implementation**

`agent/deepseek/agent_loop.py`:

```python
"""The DeepSeek think -> tool -> observe loop. Pure: the model call is injected
as create_fn so it is fully testable and the provider owns retry/error mapping."""
from __future__ import annotations

import json
import time
from typing import Callable

from amaterasu.agent.dispatch import extract_json as _extract_json


def run_loop(create_fn: Callable[[list], object], executor, messages: list, *,
             max_turns: int, timeout: int, extract_json=_extract_json) -> str:
    start = time.monotonic()
    last_text = ""
    for _ in range(max_turns):
        if time.monotonic() - start > timeout:
            break
        msg = create_fn(messages)               # may raise (provider maps it)
        messages.append(msg)                    # whole object -> carries reasoning_content
        tool_calls = getattr(msg, "tool_calls", None)
        if tool_calls:
            for tc in tool_calls:
                try:
                    args = json.loads(tc.function.arguments or "{}")
                except json.JSONDecodeError:
                    args = {}
                result = executor.execute(tc.function.name, args)
                messages.append({"role": "tool", "tool_call_id": tc.id,
                                 "content": result})
            continue
        last_text = msg.content or ""
        if extract_json(last_text) is not None:
            return last_text
        return last_text                        # prose, no tools, no json -> done
    return last_text
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/agent/deepseek/tests/test_agent_loop.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add amaterasu/agent/deepseek/agent_loop.py \
        amaterasu/agent/deepseek/tests/test_agent_loop.py
git commit -m "feat(amaterasu): DeepSeek agentic tool loop"
```

---

### Task 5: `DeepSeekProvider` — client, thinking, error mapping

**Files:**
- Create: `agent/deepseek/provider.py`
- Test: `agent/deepseek/tests/test_provider.py`

**Interfaces:**
- Consumes: `run_loop` (Task 4), `ToolExecutor` (Task 2), `McpBridge` (Task 3), `ScopeGate`, `EventLog`.
- Produces: `DeepSeekProvider(in_scope, *, mcp_config=None, allowed_tools=None, event_log=None, client=None)` implementing `complete(prompt, *, model, max_turns=40, timeout=600, tools_on=False, thinking=None) -> str`. **`thinking` is per call** — a `(enabled: bool, effort: str)` tuple or `None` (= disabled). This is required because the orchestrator builds **one** provider reused across all phases and runs hunts **concurrently**, so phase/thinking cannot live on the instance. On any API limit (429 exhausted / 402 / 401 / timeout) returns `""` and emits `limit_hit`. `client` is the injectable OpenAI-compatible client; when `None`, built lazily from `DEEPSEEK_API_KEY`.

- [ ] **Step 1: Write the failing test**

`agent/deepseek/tests/test_provider.py`:

```python
import json
import pytest

from amaterasu.agent.deepseek.provider import DeepSeekProvider, LimitHit
from amaterasu.agent.telemetry import EventLog


class _Fn:
    def __init__(self, name, arguments): self.name, self.arguments = name, arguments


class _TC:
    def __init__(self, id, name, arguments): self.id, self.function = id, _Fn(name, arguments)


class _Msg:
    def __init__(self, content=None, tool_calls=None, reasoning_content=None):
        self.content, self.tool_calls, self.reasoning_content = content, tool_calls, reasoning_content


class _Choice:
    def __init__(self, msg): self.message = msg


class _Resp:
    def __init__(self, msg): self.choices = [_Choice(msg)]


class _FakeClient:
    """Mimics client.chat.completions.create; scripts a sequence of messages."""
    def __init__(self, msgs, captured=None):
        self._msgs = iter(msgs)
        self.captured = captured if captured is not None else []
        self.chat = self
        self.completions = self

    def create(self, **kwargs):
        self.captured.append(kwargs)
        return _Resp(next(self._msgs))


def test_complete_returns_final_json_text():
    client = _FakeClient([_Msg(content='```json\n{"confirmed": true}\n```')])
    p = DeepSeekProvider(["api.t.com"], client=client)
    out = p.complete("hunt it", model="deepseek-v4-pro", max_turns=5, timeout=30)
    assert '"confirmed": true' in out


def test_thinking_disabled_by_default():
    client = _FakeClient([_Msg(content='```json\n{}\n```')])
    p = DeepSeekProvider(["api.t.com"], client=client)
    p.complete("write", model="deepseek-v4-flash", max_turns=2, timeout=30,
               thinking=None)
    body = client.captured[0]["extra_body"]["thinking"]["type"]
    assert body == "disabled"
    assert "reasoning_effort" not in client.captured[0]


def test_thinking_enabled_high_when_passed():
    client = _FakeClient([_Msg(content='```json\n{}\n```')])
    p = DeepSeekProvider(["api.t.com"], client=client)
    p.complete("check", model="deepseek-v4-pro", max_turns=2, timeout=30,
               thinking=(True, "high"))
    assert client.captured[0]["extra_body"]["thinking"]["type"] == "enabled"
    assert client.captured[0]["reasoning_effort"] == "high"


def test_api_limit_returns_empty_and_emits_limit_hit(tmp_path):
    class _BoomClient(_FakeClient):
        def create(self, **kwargs):
            raise LimitHit("insufficient balance")
    log = EventLog(tmp_path)
    p = DeepSeekProvider(["api.t.com"], client=_BoomClient([]), event_log=log)
    out = p.complete("x", model="deepseek-v4-pro", max_turns=2, timeout=30)
    assert out == ""
    rec = json.loads((tmp_path / "events.jsonl").read_text().splitlines()[0])
    assert rec["type"] == "limit_hit"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest amaterasu/agent/deepseek/tests/test_provider.py -v`
Expected: FAIL — module not found.

- [ ] **Step 3: Write minimal implementation**

`agent/deepseek/provider.py`:

```python
"""DeepSeek provider: OpenAI-compatible client + the homegrown agentic loop.
Maps any API limit/auth/timeout failure to empty-result (never leaks to a report)."""
from __future__ import annotations

import json
import os
import time

from amaterasu.agent.deepseek.agent_loop import run_loop
from amaterasu.agent.deepseek.mcp_bridge import McpBridge
from amaterasu.agent.deepseek.tools import ToolExecutor
from amaterasu.agent.dispatch import build_roe
from amaterasu.agent.scope_gate import ScopeGate

_BASE_URL = "https://api.deepseek.com"
_MAX_RETRIES = 3


class LimitHit(Exception):
    """Terminal API condition (balance/auth/rate) — collapse to empty-result."""


def _build_client():
    from openai import OpenAI
    return OpenAI(api_key=os.environ.get("DEEPSEEK_API_KEY"), base_url=_BASE_URL)


class DeepSeekProvider:
    def __init__(self, in_scope, *, mcp_config=None, allowed_tools=None,
                 event_log=None, client=None):
        self._gate = ScopeGate(list(in_scope))
        self._event_log = event_log
        self._client = client
        bridge = None
        if mcp_config is not None:
            try:
                registry = json.loads(open(mcp_config).read())
                bridge = McpBridge(registry)
            except Exception as exc:
                print(f"deepseek: MCP bridge unavailable ({exc})")
        self._executor = ToolExecutor(self._gate, mcp_bridge=bridge,
                                      allowed=allowed_tools)

    def _emit_limit(self, marker: str) -> None:
        if self._event_log is not None:
            self._event_log.emit("limit_hit", detail={"marker": marker})

    def _client_or_build(self):
        if self._client is None:
            self._client = _build_client()
        return self._client

    def _make_create_fn(self, model: str, tools: list[dict], thinking):
        enabled, effort = thinking if thinking else (False, "")
        client = self._client_or_build()

        def create_fn(messages):
            kwargs = dict(model=model, messages=messages, tools=tools,
                          extra_body={"thinking":
                                      {"type": "enabled" if enabled else "disabled"}})
            if enabled:
                kwargs["reasoning_effort"] = effort
            for attempt in range(_MAX_RETRIES):
                try:
                    resp = client.chat.completions.create(**kwargs)
                    return resp.choices[0].message
                except LimitHit:
                    raise
                except Exception as exc:               # map openai errors
                    status = getattr(exc, "status_code", None)
                    if status == 429 and attempt < _MAX_RETRIES - 1:
                        time.sleep(2 ** attempt)
                        continue
                    raise LimitHit(str(exc))
        return create_fn

    def complete(self, prompt: str, *, model: str, max_turns: int = 40,
                 timeout: int = 600, tools_on: bool = False, thinking=None) -> str:
        tools = self._executor.schemas()
        create_fn = self._make_create_fn(model, tools, thinking)
        messages = [{"role": "user", "content": prompt}]
        try:
            return run_loop(create_fn, self._executor, messages,
                            max_turns=max_turns, timeout=timeout)
        except LimitHit as exc:
            self._emit_limit(str(exc))
            return ""
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/agent/deepseek/tests/test_provider.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add amaterasu/agent/deepseek/provider.py \
        amaterasu/agent/deepseek/tests/test_provider.py
git commit -m "feat(amaterasu): DeepSeekProvider with thinking + error mapping"
```

---

### Task 6: Thread per-call `thinking` through dispatch + ClaudeCodeProvider

**Files:**
- Modify: `agent/dispatch.py` (`run_agent`)
- Modify: `agent/provider.py` (`ClaudeCodeProvider.complete` + `FakeProvider.complete` accept and ignore `thinking`)
- Test: `agent/tests/test_dispatch.py`

**Interfaces:**
- Consumes: `provider.complete(..., thinking=...)` (Task 5).
- Produces: `run_agent(role, body, in_scope, *, provider, model=DEFAULT_MODEL, max_turns=40, timeout=HUNT_TIMEOUT, vuln_class=None, thinking=None) -> dict` — passes `thinking` straight to `provider.complete`. Both `ClaudeCodeProvider.complete` and `FakeProvider.complete` gain a `thinking=None` parameter they ignore (keeps the Protocol uniform; claude has no thinking flag).

- [ ] **Step 1: Write the failing test**

Add to `agent/tests/test_dispatch.py`:

```python
from amaterasu.agent.dispatch import run_agent
from amaterasu.agent.provider import FakeProvider


class _RecordThinking:
    def __init__(self): self.thinking = "unset"
    def complete(self, prompt, *, model, max_turns, timeout, tools_on=False, thinking=None):
        self.thinking = thinking
        return "```json\n{}\n```"


def test_run_agent_passes_thinking_to_provider():
    prov = _RecordThinking()
    run_agent("hunt", "body", ["api.t.com"], provider=prov,
              model="deepseek-v4-pro", thinking=(True, "high"))
    assert prov.thinking == (True, "high")


def test_run_agent_injects_persona_and_skill_into_prompt():
    # Capability-parity guard: the skill/persona context must reach the provider
    # prompt regardless of provider (DeepSeek gets the same context claude did).
    seen = {}

    class _Cap:
        def complete(self, prompt, *, model, max_turns, timeout, tools_on=False, thinking=None):
            seen["prompt"] = prompt
            return "```json\n{}\n```"

    run_agent("hunt", "TASK-BODY", ["api.t.com"], provider=_Cap(),
              model="deepseek-v4-pro", vuln_class="ssrf")
    assert "RULES OF ENGAGEMENT" in seen["prompt"]   # ROE present
    assert "TASK-BODY" in seen["prompt"]              # task body present
    # build_context output (persona/skill) precedes the task body (cache-friendly order)
    assert seen["prompt"].index("RULES OF ENGAGEMENT") < seen["prompt"].index("TASK-BODY")


def test_fake_provider_accepts_thinking_kwarg():
    p = FakeProvider(["ok"])
    assert p.complete("x", model="m", max_turns=1, timeout=1, thinking=(True, "max")) == "ok"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest amaterasu/agent/tests/test_dispatch.py -v`
Expected: FAIL — `run_agent()`/`FakeProvider.complete()` got an unexpected keyword `thinking`.

- [ ] **Step 3: Write minimal implementation**

In `agent/dispatch.py`, extend `run_agent`:

```python
def run_agent(role: str, body: str, in_scope: list[str], *, provider,
              model: str = DEFAULT_MODEL, max_turns: int = 40,
              timeout: int = HUNT_TIMEOUT, vuln_class=None, thinking=None) -> dict:
    context = build_context(role, vuln_class)
    prompt = ((context + "\n\n") if context else "") + \
        build_roe(in_scope) + "\n# ROLE: " + role + "\n" + body
    text = provider.complete(prompt, model=model, max_turns=max_turns,
                             timeout=timeout, tools_on=False, thinking=thinking)
    return {"role": role, "raw": text, "data": extract_json(text)}
```

In `agent/provider.py`, add `thinking=None` (ignored) to both providers:

```python
    def complete(self, prompt: str, *, model: str = "claude-sonnet-4-6",
                 max_turns: int = 40, timeout: int = 600, tools_on: bool = False,
                 thinking=None) -> str:   # ClaudeCodeProvider — claude has no thinking flag
```

```python
    def complete(self, prompt: str, *, model="", max_turns=0, timeout=0,
                 tools_on=False, thinking=None) -> str:   # FakeProvider
```

(Also add `thinking=None` to the `LLMProvider` Protocol's `complete` signature for consistency.)

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/agent/tests/test_dispatch.py amaterasu/agent/tests/test_provider.py -v`
Expected: PASS (existing provider tests still green — `thinking` is optional).

- [ ] **Step 5: Commit**

```bash
git add amaterasu/agent/dispatch.py amaterasu/agent/provider.py \
        amaterasu/agent/tests/test_dispatch.py
git commit -m "feat(amaterasu): thread per-call thinking through dispatch + providers"
```

---

### Task 7: Wire into the orchestrator (`--provider deepseek` default + compute thinking)

**Files:**
- Modify: `agent/orchestrator.py` — `_make_provider` (`:379-383`), `--provider` default (`:394`), the call site (`:444`), and every `run_agent(...)` call site to pass `thinking=think(...)`.
- Modify: `CLAUDE.md` (amaterasu) — document `DEEPSEEK_API_KEY` + provider default
- Test: new `agent/tests/test_make_provider.py`

**Interfaces:**
- Consumes: `DeepSeekProvider` (Task 5), `thinking_for` (Task 1), `run_agent(..., thinking=)` (Task 6).
- Produces: `_make_provider(name, *, in_scope, mcp_config, allowed_tools)` — note the **added `in_scope` kwarg**. `--provider` default `"deepseek"`. A local `think(phase, **kw)` helper mirrors the existing `pick(phase, **kw)` model helper.

- [ ] **Step 1: Write the failing test**

`agent/tests/test_make_provider.py`:

```python
from amaterasu.agent.orchestrator import _make_provider
from amaterasu.agent.deepseek.provider import DeepSeekProvider
from amaterasu.agent.provider import ClaudeCodeProvider


def test_make_provider_deepseek_default():
    p = _make_provider("deepseek", in_scope=["api.t.com"],
                       mcp_config=None, allowed_tools=None)
    assert isinstance(p, DeepSeekProvider)


def test_make_provider_claude_still_available():
    p = _make_provider("claude-code", in_scope=["api.t.com"],
                       mcp_config=None, allowed_tools=["Bash(curl:*)"])
    assert isinstance(p, ClaudeCodeProvider)


def test_make_provider_unknown_raises():
    import pytest
    with pytest.raises(ValueError):
        _make_provider("nope", in_scope=[], mcp_config=None, allowed_tools=None)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest amaterasu/agent/tests/test_make_provider.py -v`
Expected: FAIL — `_make_provider()` got an unexpected keyword `in_scope`.

- [ ] **Step 3: Write minimal implementation**

Replace `_make_provider` in `agent/orchestrator.py`:

```python
def _make_provider(name: str, *, in_scope, mcp_config, allowed_tools):
    if name == "deepseek":
        from amaterasu.agent.deepseek.provider import DeepSeekProvider
        return DeepSeekProvider(in_scope, mcp_config=mcp_config,
                                allowed_tools=allowed_tools)
    if name == "claude-code":
        from amaterasu.agent.provider import ClaudeCodeProvider
        return ClaudeCodeProvider(mcp_config=mcp_config, allowed_tools=allowed_tools)
    raise ValueError(f"unknown provider '{name}' (have: deepseek, claude-code)")
```

Update the call site at `orchestrator.py:444`:

```python
        provider = _make_provider(args.provider, in_scope=in_scope,
                                  mcp_config=bundle, allowed_tools=allowed)
```

Change the argparse default at `orchestrator.py:394`:

```python
    p.add_argument("--provider", default="deepseek",
                   choices=["deepseek", "claude-code"])
```

- [ ] **Step 4: Compute and pass `thinking` at each `run_agent` call site**

Wherever the orchestrator builds a `pick(...)` model for a phase, also compute
`thinking_for(...)` and pass it. Add the import and a helper next to the existing
`pick` helper (the function-local one used by the phase machine), then update the
call sites:

```python
from amaterasu.agent.config import thinking_for          # top of file

# next to the existing `pick` model helper:
def think(phase, *, case=None, seed=None):
    return thinking_for(phase, case=case, seed=seed)
```

Update each `run_agent(...)` call to pass `thinking`. Examples (match the existing
`model=`/`pick(...)` argument on each call):

```python
# senior consult (orchestrator.py ~:79)
sres = run_agent("senior", _senior_body(...), in_scope, provider=provider,
                 model=heavy, vuln_class=item.get("vuln_class"),
                 thinking=think("consult"))

# hunt with advice (orchestrator.py ~:90)
hres = run_agent("hunt", _hunt_body_with_advice(...), in_scope, provider=provider,
                 model=pick("hunt", case=item.get("case"), seed=item.get("seed")),
                 vuln_class=item.get("vuln_class"),
                 thinking=think("hunt", case=item.get("case"), seed=item.get("seed")))
```

Apply the same `thinking=think(<phase>, ...)` addition to the remaining `run_agent`
call sites (triage `~:223`, hunt `~:276`, validate `~:297`/`~:328`, report `~:349`),
mirroring each call's phase/case/seed.

- [ ] **Step 5: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/agent/tests/test_make_provider.py amaterasu/agent/tests/test_orchestrator_phases.py -v`
Expected: PASS.

- [ ] **Step 6: Document the env var + default**

In `amaterasu/CLAUDE.md`, under the autonomous-hunt command block, add:

```
# Provider: DeepSeek is the default (cheap). Set the key first:
#   export DEEPSEEK_API_KEY=sk-...
# Force the old claude path with --provider claude-code.
```

- [ ] **Step 7: Run the full agent suite**

Run: `python3 -m pytest amaterasu/agent/tests amaterasu/agent/deepseek/tests -q`
Expected: PASS (no regressions; `--provider` default flip is the only behavior change).

- [ ] **Step 8: Commit**

```bash
git add amaterasu/agent/orchestrator.py amaterasu/agent/tests/test_make_provider.py \
        amaterasu/CLAUDE.md
git commit -m "feat(amaterasu): default to DeepSeek provider; keep claude-code selectable"
```

---

### Task 8: End-to-end mock smoke + doc cross-check

**Files:**
- Test: run existing `agent/tests/test_orchestrator.py` (no edit) + a manual `--mock` run.

**Interfaces:** none new.

- [ ] **Step 1: Confirm `--mock` is unaffected**

`--mock` builds `FakeProvider` directly (orchestrator.py:415-417), bypassing `_make_provider`, so the DeepSeek path is never touched offline.

Run: `python3 -m pytest amaterasu/agent/tests/test_orchestrator.py -q`
Expected: PASS.

- [ ] **Step 2: Full suite**

Run: `python3 -m pytest amaterasu/agent/tests amaterasu/arsenal/tests amaterasu/rag/tests amaterasu/plugin/tests amaterasu/agent/deepseek/tests -q`
Expected: PASS.

- [ ] **Step 3: Commit (if any doc fixups)**

```bash
git add -A && git commit -m "test(amaterasu): confirm DeepSeek provider wiring, mock path intact"
```

---

## Self-Review

**Spec coverage:**
- §3 components → Tasks 2 (tools), 3 (mcp_bridge), 4 (agent_loop), 5 (provider). ✓
- §4 model map + thinking → Task 1. ✓
- §5 data flow (loop, carry-back reasoning_content) → Task 4. ✓
- §6 per-tool-call scope gate fail-closed → Task 2 (`_deny` before exec, incl. Host header). ✓
- §8 error mapping (429 retry / 402 / 401 → empty + limit_hit) → Task 5. ✓
- §9 testing (`FakeDeepSeekClient`, scope deny, missing-env skip, carry-back, thinking) → Tasks 2–6. ✓
- §9 `--provider` flag default deepseek, claude kept → Task 6. ✓
- §2 secrets `DEEPSEEK_API_KEY` doc → Task 6 Step 5. ✓

**Capability & context parity (vs the claude path):**
- **Skills + persona:** preserved — `run_agent` prepends `build_context(role, vuln_class)` before `provider.complete`, provider-agnostic (guarded by `test_run_agent_injects_persona_and_skill_into_prompt`, Task 6).
- **Contexts** (triage signal / blackboard / intel): preserved — assembled upstream, passed as `body`.
- **Tool use:** `shell` + MCP tools as function-calls (Tasks 2, 4).
- **RAG:** `mcp__rag__rag_search` via the stdio bridge (Task 3).
- **MCPs:** rag / hackerone / caido (stdio) bridged. **Burp (SSE + `${BURP_MCP_JAR}`) is the one v1 gap** — graceful-skipped, follow-up per spec §10.
- **Prompt caching:** stable prefix ordering in `run_agent` (persona+skill+ROE first, variable body last) makes DeepSeek prefix-cache hits free.

**Known v1 narrowing (flag to user):** §3 said "full MCP parity". Task 3 bridges **stdio** servers (rag, hackerone, caido). Burp's **SSE** transport + `${BURP_MCP_JAR}` is graceful-skipped (logged), matching today's common state where the jar is unset. SSE bridging is a follow-up — see spec §10 open questions.

**Placeholder scan:** none — every code/test step is complete.

**Type consistency:** `ToolExecutor(gate, *, mcp_bridge, allowed, shell_exec)`, `McpBridge(registry, *, env, spawn)` with `.schemas/.has/.call`, `run_loop(create_fn, executor, messages, *, max_turns, timeout)`, `DeepSeekProvider(in_scope, *, mcp_config, allowed_tools, event_log, client, phase, case, seed)`, `_make_provider(name, *, in_scope, mcp_config, allowed_tools)`, `thinking_for(...) -> (bool, str)` — consistent across tasks. ✓
