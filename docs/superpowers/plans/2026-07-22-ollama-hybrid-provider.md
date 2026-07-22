# Ollama Hybrid Provider Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a `--provider ollama` option that routes only the MODEL_CHEAP tier (triage, report, hunt-with-no-signal) to a local Ollama model (`qwen3.5:9b` by default), falling back to DeepSeek on any failure — MID/HEAVY tiers stay on DeepSeek unchanged.

**Architecture:** A new `HybridProvider` class (composition, not inheritance) wraps an existing, unmodified `DeepSeekProvider` instance. It shares that instance's `ToolExecutor` (so scope-gate/MCP bridge/docker sandbox tool-calling work identically for Ollama-driven calls) and reuses the existing generic `run_loop` from `agent/deepseek/agent_loop.py`. Per-call routing: `model == MODEL_CHEAP` → try Ollama once (short timeout, no retry) → any exception or empty result falls through to `self._deepseek.complete(...)` unchanged. Any other model never touches Ollama.

**Tech Stack:** Python 3, `openai` SDK (OpenAI-compatible client pointed at Ollama's `/v1` endpoint — see https://github.com/ollama/ollama/blob/main/docs/api.md), pytest.

## Global Constraints

- Spec: `docs/superpowers/specs/2026-07-22-ollama-hybrid-provider-design.md` (read before starting — this plan implements it verbatim).
- Do not modify `agent/deepseek/provider.py` (`DeepSeekProvider`) — `HybridProvider` wraps it, never edits it.
- Do not change `PHASE_MODELS`, `model_for()`, or any model-id string in `config.py` — routing is provider-layer only.
- Do not change MID/HEAVY routing, senior consult (`consult.py`), or `--model` override behavior.
- No health-check/probe of Ollama at run start. No new scope-gate/egress logic for the LLM inference call itself.
- Tests run from inside this repo: `python3 -m pytest agent/tests` and `python3 -m pytest agent/deepseek/tests` (per `CLAUDE.md`). No `PYTHONPATH` needed — `conftest.py` at repo root handles it.

---

## File Structure

| File | Change |
|---|---|
| `agent/config.py` | Add `OLLAMA_BASE_URL`, `OLLAMA_MODEL`, `OLLAMA_API_TIMEOUT` constants |
| `.env.example` | Add commented `OLLAMA_BASE_URL` / `OLLAMA_MODEL` entries |
| `agent/ollama_provider.py` | **New.** `HybridProvider` class |
| `agent/tests/test_ollama_provider.py` | **New.** Unit tests for `HybridProvider` |
| `agent/orchestrator.py` | `--provider` choices gain `"ollama"`; `_make_provider` gains a branch |
| `agent/tests/test_orchestrator.py` | One new test: `_make_provider("ollama", ...)` |

---

### Task 1: Ollama config constants

**Files:**
- Modify: `agent/config.py` (append near the existing `DS_FLASH`/`DS_PRO` block, after line ~235 where `LLM_PRICING_PER_1M` is defined)
- Modify: `.env.example`
- Test: `agent/tests/test_config_ollama.py` (new)

**Interfaces:**
- Produces: `amaterasu.agent.config.OLLAMA_BASE_URL` (str), `amaterasu.agent.config.OLLAMA_MODEL` (str), `amaterasu.agent.config.OLLAMA_API_TIMEOUT` (int) — all read at import time from `os.environ`, defaults if unset.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_config_ollama.py`:

```python
import importlib
import os


def test_ollama_defaults_when_env_unset(monkeypatch):
    monkeypatch.delenv("OLLAMA_BASE_URL", raising=False)
    monkeypatch.delenv("OLLAMA_MODEL", raising=False)
    from amaterasu.agent import config
    importlib.reload(config)
    assert config.OLLAMA_BASE_URL == "http://localhost:11434/v1"
    assert config.OLLAMA_MODEL == "qwen3.5:9b"
    assert config.OLLAMA_API_TIMEOUT == 45


def test_ollama_env_overrides(monkeypatch):
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://gpu-box:11434/v1")
    monkeypatch.setenv("OLLAMA_MODEL", "qwen3.5:14b")
    from amaterasu.agent import config
    importlib.reload(config)
    assert config.OLLAMA_BASE_URL == "http://gpu-box:11434/v1"
    assert config.OLLAMA_MODEL == "qwen3.5:14b"
    # restore defaults for any test that imports config afterward in this process
    monkeypatch.delenv("OLLAMA_BASE_URL", raising=False)
    monkeypatch.delenv("OLLAMA_MODEL", raising=False)
    importlib.reload(config)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_config_ollama.py -v`
Expected: FAIL — `AttributeError: module 'amaterasu.agent.config' has no attribute 'OLLAMA_BASE_URL'`

- [ ] **Step 3: Add the constants**

In `agent/config.py`, immediately after the `LLM_PRICING_PER_1M` dict / `llm_cost_usd` function block (around where `DS_FLASH`/`DS_PRO` and back-compat aliases live, before `DEFAULT_PROVIDER = "deepseek"`), add:

```python
# ── Ollama hybrid provider (CHEAP tier only) ─────────────────────────────────
# OpenAI-compatible endpoint: https://github.com/ollama/ollama/blob/main/docs/api.md
OLLAMA_BASE_URL = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434/v1")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "qwen3.5:9b")
OLLAMA_API_TIMEOUT = 45   # seconds; one attempt, no retry — a stuck/absent local
                          # model must fail fast so HybridProvider falls back to
                          # DeepSeek within the phase's own timeout budget.
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_config_ollama.py -v`
Expected: PASS (2 tests)

- [ ] **Step 5: Add `.env.example` entries**

In `.env.example`, after the `DEEPSEEK_API_KEY` line, add:

```
# Optional: local Ollama model for the MODEL_CHEAP tier (triage/report/hunt-root).
# Any failure (down, timeout, empty reply) falls back to DeepSeek automatically.
# Ollama API: https://github.com/ollama/ollama/blob/main/docs/api.md
# OLLAMA_BASE_URL=http://localhost:11434/v1
# OLLAMA_MODEL=qwen3.5:9b
```

- [ ] **Step 6: Run full config test file once more, then commit**

Run: `python3 -m pytest agent/tests/test_config_ollama.py -v`
Expected: PASS

```bash
git add agent/config.py agent/tests/test_config_ollama.py .env.example
git commit -m "feat(config): add Ollama endpoint/model constants for hybrid provider"
```

---

### Task 2: `HybridProvider` class

**Files:**
- Create: `agent/ollama_provider.py`
- Test: `agent/tests/test_ollama_provider.py` (new)

**Interfaces:**
- Consumes: `amaterasu.agent.config.MODEL_CHEAP` (str, = `"deepseek-v4-flash"`), `amaterasu.agent.config.OLLAMA_API_TIMEOUT` (int), `amaterasu.agent.config.llm_cost_usd(model, in_tok, out_tok)` (returns `float | None`), `amaterasu.agent.deepseek.agent_loop.run_loop(create_fn, executor, messages, *, max_turns, timeout, usage_sink=None, thoughts_sink=None, harvest_fn=None) -> str`, a `DeepSeekProvider` instance (`amaterasu.agent.deepseek.provider.DeepSeekProvider`) exposing `._executor` (a `ToolExecutor` with `.schemas() -> list[dict]`) and `.complete(prompt, *, model, max_turns, timeout, tools_on, thinking) -> str`, and settable `.event_log`.
- Produces: `amaterasu.agent.ollama_provider.HybridProvider(deepseek, *, base_url: str, model: str, client=None, event_log=None)` satisfying the `LLMProvider` protocol: `.complete(prompt, *, model, max_turns=40, timeout=600, tools_on=False, thinking=None) -> str`. Settable `.event_log` property that cascades to the wrapped `DeepSeekProvider`.

- [ ] **Step 1: Write the failing tests**

Create `agent/tests/test_ollama_provider.py`:

```python
from types import SimpleNamespace

from amaterasu.agent.deepseek.provider import DeepSeekProvider
from amaterasu.agent.ollama_provider import HybridProvider


class _Fn:
    def __init__(self, name, arguments): self.name, self.arguments = name, arguments


class _TC:
    def __init__(self, id, name, arguments): self.id, self.function = id, _Fn(name, arguments)


class _Msg:
    def __init__(self, content=None, tool_calls=None):
        self.content, self.tool_calls = content, tool_calls


class _Choice:
    def __init__(self, msg): self.message = msg


class _Resp:
    def __init__(self, msg, usage=None):
        self.choices = [_Choice(msg)]
        self.usage = usage


class _FakeOllamaClient:
    """Mimics client.chat.completions.create; scripts a sequence of messages,
    or raises if constructed with raise_exc."""
    def __init__(self, msgs=None, raise_exc=None, captured=None):
        self._msgs = iter(msgs or [])
        self._raise_exc = raise_exc
        self.captured = captured if captured is not None else []
        self.chat = self
        self.completions = self

    def create(self, **kwargs):
        self.captured.append(kwargs)
        if self._raise_exc:
            raise self._raise_exc
        return _Resp(next(self._msgs), usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5))


def _deepseek(client=None):
    # shell_exec injected so construction never touches docker (matches
    # existing DeepSeekProvider test pattern in agent/deepseek/tests/test_provider.py)
    return DeepSeekProvider(["api.t.com"], client=client,
                            shell_exec=lambda *a, **k: ("", 0))


def test_cheap_model_success_never_calls_deepseek():
    ollama_client = _FakeOllamaClient([_Msg(content='```json\n{"ok": true}\n```')])
    ds = _deepseek(client=_FakeOllamaClient([_Msg(content="SHOULD NOT BE CALLED")]))
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       client=ollama_client)
    out = p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert '"ok": true' in out
    assert ollama_client.captured[0]["model"] == "qwen3.5:9b"


def test_cheap_model_exception_falls_back_to_deepseek_same_model():
    ollama_client = _FakeOllamaClient(raise_exc=ConnectionError("refused"))
    ds_client = _FakeOllamaClient([_Msg(content='```json\n{"fallback": true}\n```')])
    ds = _deepseek(client=ds_client)
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       client=ollama_client)
    out = p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert '"fallback": true' in out
    assert ds_client.captured[0]["model"] == "deepseek-v4-flash"


def test_cheap_model_empty_result_falls_back_to_deepseek():
    ollama_client = _FakeOllamaClient([_Msg(content="")])
    ds_client = _FakeOllamaClient([_Msg(content='```json\n{"fallback": true}\n```')])
    ds = _deepseek(client=ds_client)
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       client=ollama_client)
    out = p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert '"fallback": true' in out


def test_non_cheap_model_never_touches_ollama():
    ollama_client = _FakeOllamaClient([_Msg(content="SHOULD NOT BE CALLED")])
    ds_client = _FakeOllamaClient([_Msg(content='```json\n{"pro": true}\n```')])
    ds = _deepseek(client=ds_client)
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       client=ollama_client)
    out = p.complete("cve analyst pass", model="deepseek-v4-pro", max_turns=5,
                     timeout=30)
    assert '"pro": true' in out
    assert ollama_client.captured == []


def test_tool_call_round_trips_through_shared_executor():
    ran = []
    ds = DeepSeekProvider(["api.t.com"],
                          client=_FakeOllamaClient([_Msg(content="unused")]),
                          shell_exec=lambda c: ran.append(c) or "INJECTED")
    ollama_client = _FakeOllamaClient([
        _Msg(tool_calls=[_TC("c1", "shell", '{"command": "curl https://api.t.com/x"}')]),
        _Msg(content='```json\n{"ok": true}\n```'),
    ])
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       client=ollama_client)
    out = p.complete("hunt", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert ran == ["curl https://api.t.com/x"]
    assert '"ok": true' in out


def test_event_log_setter_cascades_to_wrapped_deepseek():
    ds = _deepseek()
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b")
    assert p.event_log is None
    log = object()
    p.event_log = log
    assert ds.event_log is log
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_ollama_provider.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'amaterasu.agent.ollama_provider'`

- [ ] **Step 3: Write `agent/ollama_provider.py`**

```python
"""Hybrid LLM provider: routes the MODEL_CHEAP tier to a local Ollama model,
falling back to DeepSeek on any failure (connection error, timeout, empty
result). MID/HEAVY always go straight to DeepSeek — never touch Ollama.

See docs/superpowers/specs/2026-07-22-ollama-hybrid-provider-design.md.
Ollama's OpenAI-compatible endpoint: https://github.com/ollama/ollama/blob/main/docs/api.md
"""
from __future__ import annotations

from amaterasu.agent.config import MODEL_CHEAP, OLLAMA_API_TIMEOUT, llm_cost_usd
from amaterasu.agent.deepseek.agent_loop import run_loop


class HybridProvider:
    def __init__(self, deepseek, *, base_url: str, model: str, client=None,
                 event_log=None):
        self._deepseek = deepseek
        self._executor = deepseek._executor
        self._base_url = base_url
        self._ollama_model = model
        self._client = client
        self._event_log = event_log

    @property
    def event_log(self):
        return self._event_log

    @event_log.setter
    def event_log(self, value):
        self._event_log = value
        self._deepseek.event_log = value

    def _client_or_build(self):
        if self._client is None:
            from openai import OpenAI
            self._client = OpenAI(api_key="ollama", base_url=self._base_url,
                                  timeout=OLLAMA_API_TIMEOUT, max_retries=0)
        return self._client

    def _make_create_fn(self, tools: list[dict]):
        client = self._client_or_build()

        def create_fn(messages):
            kwargs = dict(model=self._ollama_model, messages=messages)
            if tools:
                kwargs["tools"] = tools
            resp = client.chat.completions.create(**kwargs)
            m = resp.choices[0].message
            object.__setattr__(m, "usage", getattr(resp, "usage", None))
            return m
        return create_fn

    def _emit_llm_call(self, usage_sink: list) -> None:
        if self._event_log is None:
            return
        in_tok = sum(getattr(u, "prompt_tokens", 0) or 0 for u in usage_sink)
        out_tok = sum(getattr(u, "completion_tokens", 0) or 0 for u in usage_sink)
        self._event_log.emit(
            "llm_call",
            host=getattr(self._event_log, "_current_host", None),
            phase=getattr(self._event_log, "_current_phase", None),
            detail={"model": self._ollama_model, "input_tokens": in_tok,
                    "output_tokens": out_tok,
                    "cost_usd": llm_cost_usd(self._ollama_model, in_tok, out_tok),
                    "num_turns": len(usage_sink)})

    def _complete_ollama(self, prompt: str, *, max_turns: int, timeout: int) -> str:
        tools = self._executor.schemas()
        create_fn = self._make_create_fn(tools)
        harvest_fn = self._make_create_fn([])
        messages = [{"role": "user", "content": prompt}]
        usage_sink: list = []
        text = run_loop(create_fn, self._executor, messages, max_turns=max_turns,
                        timeout=timeout, usage_sink=usage_sink, thoughts_sink=[],
                        harvest_fn=harvest_fn)
        self._emit_llm_call(usage_sink)
        return text

    def complete(self, prompt: str, *, model: str, max_turns: int = 40,
                timeout: int = 600, tools_on: bool = False, thinking=None) -> str:
        if model == MODEL_CHEAP:
            try:
                text = self._complete_ollama(prompt, max_turns=max_turns,
                                             timeout=timeout)
                if text and text.strip():
                    return text
            except Exception:
                pass   # any failure -> fall through to DeepSeek, no retry
        return self._deepseek.complete(prompt, model=model, max_turns=max_turns,
                                       timeout=timeout, tools_on=tools_on,
                                       thinking=thinking)
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_ollama_provider.py -v`
Expected: PASS (6 tests)

- [ ] **Step 5: Run the full deepseek + agent test suites to confirm no regression**

Run: `python3 -m pytest agent/tests agent/deepseek/tests`
Expected: PASS (all green, same count as before plus the new 6+2 tests)

- [ ] **Step 6: Commit**

```bash
git add agent/ollama_provider.py agent/tests/test_ollama_provider.py
git commit -m "feat(agent): add HybridProvider — CHEAP tier to local Ollama, fallback to DeepSeek"
```

---

### Task 3: Wire `--provider ollama` into the orchestrator CLI

**Files:**
- Modify: `agent/orchestrator.py:1454-1462` (`_make_provider`), `agent/orchestrator.py:1489` (`--provider` choices)
- Test: `agent/tests/test_orchestrator.py`

**Interfaces:**
- Consumes: `amaterasu.agent.ollama_provider.HybridProvider` (Task 2), `amaterasu.agent.config.OLLAMA_BASE_URL`, `amaterasu.agent.config.OLLAMA_MODEL` (Task 1), existing `amaterasu.agent.deepseek.provider.DeepSeekProvider`.
- Produces: `_make_provider("ollama", in_scope=..., mcp_config=..., allowed_tools=...)` returns a `HybridProvider` wrapping a `DeepSeekProvider`.

- [ ] **Step 1: Write the failing test**

Find the existing provider-construction test class in `agent/tests/test_orchestrator.py` (search `_make_provider` — it's referenced via `monkeypatch.setattr(orchestrator, "_make_provider", ...)` at line 339 for other tests; add a new standalone test near any existing `_make_provider`/provider-selection tests, or at end of file if none exist in that style):

```python
def test_make_provider_ollama_returns_hybrid_wrapping_deepseek():
    from amaterasu.agent import orchestrator
    from amaterasu.agent.ollama_provider import HybridProvider
    from amaterasu.agent.deepseek.provider import DeepSeekProvider

    provider = orchestrator._make_provider(
        "ollama", in_scope=["api.t.com"], mcp_config=None, allowed_tools=None)
    assert isinstance(provider, HybridProvider)
    assert isinstance(provider._deepseek, DeepSeekProvider)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -k test_make_provider_ollama -v`
Expected: FAIL — `ValueError: unknown provider 'ollama' (have: deepseek, claude-code)`

- [ ] **Step 3: Add the `ollama` branch and CLI choice**

In `agent/orchestrator.py`, replace the `_make_provider` function (around line 1454):

```python
def _make_provider(name: str, *, in_scope, mcp_config, allowed_tools):
    if name == "deepseek":
        from amaterasu.agent.deepseek.provider import DeepSeekProvider
        return DeepSeekProvider(in_scope, mcp_config=mcp_config,
                                allowed_tools=allowed_tools)
    if name == "claude-code":
        from amaterasu.agent.provider import ClaudeCodeProvider
        return ClaudeCodeProvider(mcp_config=mcp_config, allowed_tools=allowed_tools)
    if name == "ollama":
        from amaterasu.agent.config import OLLAMA_BASE_URL, OLLAMA_MODEL
        from amaterasu.agent.deepseek.provider import DeepSeekProvider
        from amaterasu.agent.ollama_provider import HybridProvider
        ds = DeepSeekProvider(in_scope, mcp_config=mcp_config,
                              allowed_tools=allowed_tools)
        return HybridProvider(ds, base_url=OLLAMA_BASE_URL, model=OLLAMA_MODEL)
    raise ValueError(f"unknown provider '{name}' (have: deepseek, claude-code, ollama)")
```

And at line 1489, change:

```python
p.add_argument("--provider", default="deepseek", choices=["deepseek", "claude-code"])
```

to:

```python
p.add_argument("--provider", default="deepseek",
               choices=["deepseek", "claude-code", "ollama"])
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -k test_make_provider_ollama -v`
Expected: PASS

- [ ] **Step 5: Run the full agent test suite**

Run: `python3 -m pytest agent/tests`
Expected: PASS (all green)

- [ ] **Step 6: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_orchestrator.py
git commit -m "feat(orchestrator): add --provider ollama (hybrid: CHEAP local, MID/HEAVY DeepSeek)"
```

---

## Manual smoke test (not automated — requires a running Ollama with qwen3.5:9b pulled)

After Task 3 lands, verify against a real local Ollama before relying on this in a live hunt:

```bash
ollama pull qwen3.5:9b   # if not already pulled
ollama serve &           # if not already running (default :11434)
cd /home/lucas/projects/bug-bounty   # PARENT dir — import root
python3 -m amaterasu.agent.orchestrator <apex> --scope <program-dir> \
    --provider ollama --phases triage --mock
```

Confirm in the run's `events.jsonl` that at least one `llm_call` event has
`detail.model == "qwen3.5:9b"` (Ollama served it) and, if Ollama isn't running,
confirm the run still completes with `deepseek-v4-flash` events only (clean
fallback, no crash). This step validates the open risk noted in the spec
(qwen3.5:9b's actual tool-calling reliability under Ollama) — not blocking for
merge, but should be done before pointing a real hunt at `--provider ollama`.

---

## Self-Review Notes

- **Spec coverage:** HybridProvider composition ✅ (Task 2), config env vars ✅ (Task 1), CLI wiring ✅ (Task 3), fallback semantics (exception + empty-result, single attempt, no retry) ✅ (Task 2 tests), telemetry (`model` field distinguishes local vs fallback, `cost_usd=None` for unpriced Ollama model) ✅ (Task 2 `_emit_llm_call`), non-goals respected (no `DeepSeekProvider` edits, no MID/HEAVY change, no scope-gate change) ✅.
- **Open risk** (qwen3.5:9b tool-calling reliability) is explicitly called out as a manual smoke-test step, not silently dropped.
- **Type/interface consistency:** `HybridProvider.complete()` signature matches `LLMProvider` Protocol in `agent/provider.py` exactly (`prompt`, `*, model, max_turns, timeout, tools_on, thinking`). `_executor` attribute name matches `DeepSeekProvider._executor` used in existing tests (`agent/deepseek/tests/test_provider.py`).
