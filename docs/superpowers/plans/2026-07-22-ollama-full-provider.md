# Ollama Full Provider Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a second, no-fallback `OllamaProvider` that routes every tier (CHEAP/MID/HEAVY) to the local Ollama model, and rename the CLI so `--provider ollama` means this 100%-local provider while the existing partial+fallback provider (`HybridProvider`, unchanged behavior) moves to `--provider hybrid`.

**Architecture:** Extract the Ollama-call plumbing shared by both providers (client construction, the `run_loop`/`ToolExecutor` wiring, `llm_call` telemetry, `close()`/`last_cost_usd`/`last_thoughts` delegation to the wrapped `DeepSeekProvider`) into a private base class `_OllamaCaller` in `agent/ollama_provider.py`. `HybridProvider` and the new `OllamaProvider` each become a thin subclass defining only `complete()`. Both still construct a `DeepSeekProvider` purely for its `._executor` (scope-gate + MCP bridge + tool schemas) and for MCP-subprocess cleanup via `close()` — `OllamaProvider` never calls the wrapped provider's `.complete()`.

**Tech Stack:** Python 3, `openai` SDK (already used by `HybridProvider`), pytest.

## Global Constraints

- Spec: `docs/superpowers/specs/2026-07-22-ollama-full-provider-design.md` (read before starting — this plan implements it verbatim).
- The refactor extracting `_OllamaCaller` must not change `HybridProvider`'s existing observable behavior — every existing test in `agent/tests/test_ollama_provider.py` must keep passing unchanged (same test code, same assertions) after Task 1.
- `OllamaProvider.complete()` has **no try/except** around the Ollama call — any exception propagates to the caller. An empty/whitespace result is returned as-is (not treated as failure, no fallback attempted).
- No health-check/probe of Ollama at run start. No new scope-gate/egress logic for the LLM inference call itself.
- No change to `PHASE_MODELS`, `model_for()`, `pick()`, or any model-id string in `config.py`.
- No new config constants — reuse `OLLAMA_BASE_URL`, `OLLAMA_MODEL`, `OLLAMA_API_TIMEOUT` from `agent/config.py` (already added for the hybrid provider).
- CLI rename is a breaking change, done outright (no deprecation shim): `--provider ollama` moves from meaning `HybridProvider` to meaning the new `OllamaProvider`; `--provider hybrid` is the new slot for the unchanged `HybridProvider`.
- Tests run from inside this repo: `python3 -m pytest agent/tests` (per `CLAUDE.md`). No `PYTHONPATH` needed — `conftest.py` at repo root handles it.

---

## File Structure

| File | Change |
|---|---|
| `agent/ollama_provider.py` | Refactor: extract `_OllamaCaller` base; `HybridProvider` becomes a thin subclass (behavior unchanged); add `OllamaProvider` (new, thin subclass, no fallback) |
| `agent/tests/test_ollama_provider.py` | Existing tests unchanged (still exercise `HybridProvider`); add new tests for `OllamaProvider` |
| `agent/orchestrator.py` | `_make_provider` gains a `"hybrid"` branch (moved from the old `"ollama"` branch) and a new `"ollama"` branch (returns `OllamaProvider`); `--provider` choices become `["deepseek", "claude-code", "hybrid", "ollama"]` |
| `agent/tests/test_orchestrator.py` | Rename the existing `test_make_provider_ollama_returns_hybrid_wrapping_deepseek` to assert `"hybrid"`; add a new test asserting `_make_provider("ollama", ...)` returns an `OllamaProvider` |

---

### Task 1: Extract `_OllamaCaller` base, `HybridProvider` becomes a thin subclass

**Files:**
- Modify: `agent/ollama_provider.py` (full rewrite of the file's structure, no behavior change)
- Test: `agent/tests/test_ollama_provider.py` (no changes in this task — used as the regression gate)

**Interfaces:**
- Produces: `amaterasu.agent.ollama_provider._OllamaCaller` (not itself an `LLMProvider` — no `complete()` method), `amaterasu.agent.ollama_provider.HybridProvider(_OllamaCaller)` with identical public surface to before (`__init__(deepseek, *, base_url, model, client=None, event_log=None)`, `.complete(prompt, *, model, max_turns=40, timeout=600, tools_on=False, thinking=None)`, `.event_log` property, `.last_cost_usd`, `.last_thoughts`, `.close()`).

- [ ] **Step 1: Run the existing test suite to establish the baseline**

Run: `python3 -m pytest agent/tests/test_ollama_provider.py -v`
Expected: PASS (10 tests) — this is the regression gate for this task; every one of these 10 must still pass, unmodified, after Step 3.

- [ ] **Step 2: Note the current file content (for reference — no action)**

The current `agent/ollama_provider.py` is a single `HybridProvider` class. Its `__init__`, `event_log` property, `last_cost_usd`/`last_thoughts` properties, `close()`, `_client_or_build()`, `_make_create_fn()`, `_emit_llm_call()`, and `_complete_ollama()` are all being **moved verbatim** into a new base class — only `complete()` stays behind as `HybridProvider`'s own method.

- [ ] **Step 3: Rewrite `agent/ollama_provider.py`**

Replace the entire file with:

```python
"""LLM providers that route calls to a local Ollama model.

_OllamaCaller is the shared plumbing (client construction, the run_loop/
ToolExecutor wiring, llm_call telemetry, close()/last_cost_usd/last_thoughts
delegation to the wrapped DeepSeekProvider) used by both:

- HybridProvider: routes only the MODEL_CHEAP tier to Ollama, falling back
  to DeepSeek on any failure (connection error, timeout, empty result).
  MID/HEAVY always go straight to DeepSeek — never touch Ollama.
- OllamaProvider: routes EVERY tier to Ollama, no fallback — any failure
  propagates as a real exception. A validation-only tool for measuring the
  local model's true hunt-quality; not the production default.

See docs/superpowers/specs/2026-07-22-ollama-hybrid-provider-design.md and
docs/superpowers/specs/2026-07-22-ollama-full-provider-design.md.
Ollama's OpenAI-compatible endpoint: https://github.com/ollama/ollama/blob/main/docs/api.md
"""
from __future__ import annotations

from amaterasu.agent.config import MODEL_CHEAP, OLLAMA_API_TIMEOUT, llm_cost_usd
from amaterasu.agent.deepseek.agent_loop import run_loop


class _OllamaCaller:
    """Shared Ollama-call plumbing. Not itself an LLMProvider — HybridProvider
    and OllamaProvider each define complete() on top of this."""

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

    @property
    def last_cost_usd(self):
        return self._deepseek.last_cost_usd

    @property
    def last_thoughts(self):
        return self._deepseek.last_thoughts

    def close(self):
        """Forward to the wrapped DeepSeekProvider so its spawned MCP bridge
        subprocesses (rag/memory/replay, burp/caido) are always terminated,
        even on a --provider hybrid/ollama run."""
        return self._deepseek.close()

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

    def _emit_llm_call(self, usage_sink: list, thoughts_sink: list) -> None:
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
                    "num_turns": len(usage_sink),
                    "thoughts": thoughts_sink[-15:]})

    def _complete_ollama(self, prompt: str, *, max_turns: int, timeout: int) -> str:
        tools = self._executor.schemas()
        create_fn = self._make_create_fn(tools)
        harvest_fn = self._make_create_fn([])
        messages = [{"role": "user", "content": prompt}]
        usage_sink: list = []
        thoughts_sink: list = []
        text = run_loop(create_fn, self._executor, messages, max_turns=max_turns,
                        timeout=timeout, usage_sink=usage_sink,
                        thoughts_sink=thoughts_sink, harvest_fn=harvest_fn)
        # Mirror DeepSeekProvider's own bookkeeping onto the wrapped instance so
        # last_cost_usd/last_thoughts read-through is meaningful for calls
        # actually served by Ollama, not just DeepSeek fallback/non-cheap calls.
        in_tok = sum(getattr(u, "prompt_tokens", 0) or 0 for u in usage_sink)
        out_tok = sum(getattr(u, "completion_tokens", 0) or 0 for u in usage_sink)
        self._deepseek.last_cost_usd = llm_cost_usd(self._ollama_model, in_tok, out_tok)
        self._deepseek.last_thoughts = list(thoughts_sink)
        self._emit_llm_call(usage_sink, thoughts_sink)
        return text


class HybridProvider(_OllamaCaller):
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


class OllamaProvider(_OllamaCaller):
    def complete(self, prompt: str, *, model: str, max_turns: int = 40,
                timeout: int = 600, tools_on: bool = False, thinking=None) -> str:
        # No tier check, no try/except: every call goes to Ollama, and any
        # failure (connection error, timeout, empty/whitespace result) is a
        # real exception raised to the caller — this provider exists to
        # expose the local model's true behavior, not paper over it.
        return self._complete_ollama(prompt, max_turns=max_turns, timeout=timeout)
```

- [ ] **Step 4: Run the existing test suite to confirm no regression**

Run: `python3 -m pytest agent/tests/test_ollama_provider.py -v`
Expected: PASS (10 tests, same 10 as Step 1, unmodified)

- [ ] **Step 5: Run the full agent test suite**

Run: `python3 -m pytest agent/tests`
Expected: PASS (no regressions — `HybridProvider` import path and behavior are unchanged, `agent/orchestrator.py` still imports `HybridProvider` from the same module at this point)

- [ ] **Step 6: Commit**

```bash
git add agent/ollama_provider.py
git commit -m "refactor(agent): extract _OllamaCaller base from HybridProvider (no behavior change)"
```

---

### Task 2: Add `OllamaProvider` (100% local, no fallback)

**Files:**
- Modify: `agent/tests/test_ollama_provider.py` (append new tests; add `import pytest`)
- (No changes to `agent/ollama_provider.py` in this task — `OllamaProvider` already exists from Task 1's rewrite; this task is pure test coverage for it.)

**Interfaces:**
- Consumes: `amaterasu.agent.ollama_provider.OllamaProvider` (from Task 1), `amaterasu.agent.config.MODEL_CHEAP` (`"deepseek-v4-flash"`), `amaterasu.agent.config.DS_PRO` (`"deepseek-v4-pro"`, a non-cheap model id to prove the no-tier-check behavior).
- Produces: test coverage proving `OllamaProvider` routes every tier to Ollama, propagates exceptions, returns empty results as-is, and shares the executor/close/telemetry plumbing correctly.

- [ ] **Step 1: Write the failing tests**

Add `import pytest` to the top of `agent/tests/test_ollama_provider.py` (alongside the existing `from types import SimpleNamespace`), and change the `HybridProvider` import line to also import `OllamaProvider`:

```python
from amaterasu.agent.ollama_provider import HybridProvider, OllamaProvider
```

Then append these tests to the end of the file:

```python
def test_ollama_provider_cheap_model_routes_to_ollama():
    ollama_client = _FakeOllamaClient([_Msg(content='```json\n{"ok": true}\n```')])
    ds = _deepseek()
    p = OllamaProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       client=ollama_client)
    out = p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert '"ok": true' in out
    assert ollama_client.captured[0]["model"] == "qwen3.5:9b"


def test_ollama_provider_mid_model_still_routes_to_ollama():
    # The key behavioral delta vs HybridProvider: no tier check, so even a
    # MID-tier model id (deepseek-v4-pro) still goes to Ollama, never DeepSeek.
    ollama_client = _FakeOllamaClient([_Msg(content='```json\n{"pro-on-ollama": true}\n```')])
    ds_client = _FakeOllamaClient([_Msg(content="SHOULD NOT BE CALLED")])
    ds = _deepseek(client=ds_client)
    p = OllamaProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       client=ollama_client)
    out = p.complete("cve analyst pass", model="deepseek-v4-pro", max_turns=5,
                     timeout=30)
    assert '"pro-on-ollama": true' in out
    assert ds_client.captured == []


def test_ollama_provider_exception_propagates():
    ollama_client = _FakeOllamaClient(raise_exc=ConnectionError("refused"))
    ds_client = _FakeOllamaClient([_Msg(content="SHOULD NOT BE CALLED")])
    ds = _deepseek(client=ds_client)
    p = OllamaProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       client=ollama_client)
    with pytest.raises(ConnectionError, match="refused"):
        p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert ds_client.captured == []


def test_ollama_provider_empty_result_returned_as_is():
    ollama_client = _FakeOllamaClient([_Msg(content="")])
    ds_client = _FakeOllamaClient([_Msg(content="SHOULD NOT BE CALLED")])
    ds = _deepseek(client=ds_client)
    p = OllamaProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       client=ollama_client)
    out = p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert out == ""
    assert ds_client.captured == []


def test_ollama_provider_tool_call_round_trips_through_shared_executor():
    ran = []
    ds = DeepSeekProvider(["api.t.com"],
                          client=_FakeOllamaClient([_Msg(content="unused")]),
                          shell_exec=lambda c: ran.append(c) or "INJECTED")
    ollama_client = _FakeOllamaClient([
        _Msg(tool_calls=[_TC("c1", "shell", '{"command": "curl https://api.t.com/x"}')]),
        _Msg(content='```json\n{"ok": true}\n```'),
    ])
    p = OllamaProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       client=ollama_client)
    out = p.complete("hunt", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert ran == ["curl https://api.t.com/x"]
    assert '"ok": true' in out


def test_ollama_provider_close_and_last_cost_usd_delegate_to_wrapped_deepseek():
    calls = []
    ds = _deepseek()
    ds.close = lambda: calls.append("closed")
    p = OllamaProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b")
    p.close()
    assert calls == ["closed"]

    ollama_client = _FakeOllamaClient([_Msg(content='```json\n{"ok": true}\n```')])
    ds2 = _deepseek()
    p2 = OllamaProvider(ds2, base_url="http://x:11434/v1", model="qwen3.5:9b",
                        client=ollama_client)
    p2.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert p2.last_cost_usd == ds2.last_cost_usd
    assert p2.last_thoughts == ds2.last_thoughts
```

- [ ] **Step 2: Run the new tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_ollama_provider.py -v`
Expected: PASS (16 tests — the original 10 plus these 6 new ones)

- [ ] **Step 3: Run the full agent test suite**

Run: `python3 -m pytest agent/tests`
Expected: PASS (no regressions)

- [ ] **Step 4: Commit**

```bash
git add agent/tests/test_ollama_provider.py
git commit -m "test(agent): add OllamaProvider coverage (all-tier routing, no fallback)"
```

---

### Task 3: Rename CLI — `--provider ollama` becomes 100%-local, `--provider hybrid` is the old behavior

**Files:**
- Modify: `agent/orchestrator.py` (`_make_provider` function, `--provider` argparse choices)
- Modify: `agent/tests/test_orchestrator.py` (rename existing test, add new test)

**Interfaces:**
- Consumes: `amaterasu.agent.ollama_provider.HybridProvider`, `amaterasu.agent.ollama_provider.OllamaProvider` (both from Task 1), `amaterasu.agent.config.OLLAMA_BASE_URL`, `amaterasu.agent.config.OLLAMA_MODEL`, existing `amaterasu.agent.deepseek.provider.DeepSeekProvider`.
- Produces: `_make_provider("hybrid", in_scope=..., mcp_config=..., allowed_tools=...)` returns a `HybridProvider` wrapping a `DeepSeekProvider`; `_make_provider("ollama", ...)` returns an `OllamaProvider` wrapping a `DeepSeekProvider`.

- [ ] **Step 1: Write the failing tests**

In `agent/tests/test_orchestrator.py`, find the existing test (currently at line 1168):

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

Replace it with two tests — the renamed one, plus the new `"ollama"` case:

```python
def test_make_provider_hybrid_returns_hybrid_wrapping_deepseek():
    from amaterasu.agent import orchestrator
    from amaterasu.agent.ollama_provider import HybridProvider
    from amaterasu.agent.deepseek.provider import DeepSeekProvider

    provider = orchestrator._make_provider(
        "hybrid", in_scope=["api.t.com"], mcp_config=None, allowed_tools=None)
    assert isinstance(provider, HybridProvider)
    assert isinstance(provider._deepseek, DeepSeekProvider)


def test_make_provider_ollama_returns_ollamaprovider_wrapping_deepseek():
    from amaterasu.agent import orchestrator
    from amaterasu.agent.ollama_provider import OllamaProvider
    from amaterasu.agent.deepseek.provider import DeepSeekProvider

    provider = orchestrator._make_provider(
        "ollama", in_scope=["api.t.com"], mcp_config=None, allowed_tools=None)
    assert isinstance(provider, OllamaProvider)
    assert isinstance(provider._deepseek, DeepSeekProvider)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -k "test_make_provider_hybrid or test_make_provider_ollama" -v`
Expected: FAIL — `test_make_provider_hybrid_returns_hybrid_wrapping_deepseek` fails with `ValueError: unknown provider 'hybrid' (have: deepseek, claude-code, ollama)`; `test_make_provider_ollama_returns_ollamaprovider_wrapping_deepseek` fails because `_make_provider("ollama", ...)` still returns a `HybridProvider`, not an `OllamaProvider`.

- [ ] **Step 3: Rename the branch and add the new one in `_make_provider`**

In `agent/orchestrator.py`, replace the `_make_provider` function (currently at line 1441):

```python
def _make_provider(name: str, *, in_scope, mcp_config, allowed_tools):
    if name == "deepseek":
        from amaterasu.agent.deepseek.provider import DeepSeekProvider
        return DeepSeekProvider(in_scope, mcp_config=mcp_config,
                                allowed_tools=allowed_tools)
    if name == "claude-code":
        from amaterasu.agent.provider import ClaudeCodeProvider
        return ClaudeCodeProvider(mcp_config=mcp_config, allowed_tools=allowed_tools)
    if name == "hybrid":
        from amaterasu.agent.config import OLLAMA_BASE_URL, OLLAMA_MODEL
        from amaterasu.agent.deepseek.provider import DeepSeekProvider
        from amaterasu.agent.ollama_provider import HybridProvider
        ds = DeepSeekProvider(in_scope, mcp_config=mcp_config,
                              allowed_tools=allowed_tools)
        return HybridProvider(ds, base_url=OLLAMA_BASE_URL, model=OLLAMA_MODEL)
    if name == "ollama":
        from amaterasu.agent.config import OLLAMA_BASE_URL, OLLAMA_MODEL
        from amaterasu.agent.deepseek.provider import DeepSeekProvider
        from amaterasu.agent.ollama_provider import OllamaProvider
        ds = DeepSeekProvider(in_scope, mcp_config=mcp_config,
                              allowed_tools=allowed_tools)
        return OllamaProvider(ds, base_url=OLLAMA_BASE_URL, model=OLLAMA_MODEL)
    raise ValueError(f"unknown provider '{name}' (have: deepseek, claude-code, hybrid, ollama)")
```

And at line 1483-1484, change:

```python
    p.add_argument("--provider", default="deepseek",
                   choices=["deepseek", "claude-code", "ollama"])
```

to:

```python
    p.add_argument("--provider", default="deepseek",
                   choices=["deepseek", "claude-code", "hybrid", "ollama"])
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -k "test_make_provider_hybrid or test_make_provider_ollama" -v`
Expected: PASS (2 tests)

- [ ] **Step 5: Update the stale docstring comment in `agent/ollama_provider.py`**

The `close()` docstring in `_OllamaCaller` (added in Task 1) already says `"--provider hybrid/ollama run"`, so no change needed here — this step is a no-op confirmation. Run:

Run: `grep -n "provider ollama\|provider hybrid" agent/ollama_provider.py`
Expected: one match, on the `close()` docstring, reading `"even on a --provider hybrid/ollama run."` — confirms Task 1's rewrite already used the correct post-rename wording.

- [ ] **Step 6: Run the full agent test suite**

Run: `python3 -m pytest agent/tests`
Expected: PASS (no regressions)

- [ ] **Step 7: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_orchestrator.py
git commit -m "feat(orchestrator): rename --provider ollama->hybrid, ollama now means 100%-local"
```

---

## Manual smoke test (not automated — requires a running Ollama with qwen3.5:9b pulled)

After Task 3 lands, validate against a real local Ollama + local Juice Shop (the same setup already used to validate `--provider hybrid`):

```bash
ollama serve &                      # if not already running (default :11434)
ollama pull qwen3.5:9b              # if not already pulled
docker compose -f eval/targets/docker-compose.yml up -d   # Juice Shop on :3000
cd /home/lucas/projects/bug-bounty  # PARENT dir — import root
PATH=/home/lucas/gopath/bin:$PATH python3 -m amaterasu.agent.orchestrator localhost \
    --scope amaterasu/eval/scope/juice-shop --egress off \
    --phases recon,fingerprint,triage,hunt --burp off \
    --provider ollama --target-base http://localhost:3000 \
    --out-dir amaterasu/targets/localhost
```

**The `PATH=/home/lucas/gopath/bin:$PATH` prefix is required** — `/home/lucas/.local/bin/httpx` (a Python HTTP client CLI) otherwise shadows ProjectDiscovery's real `httpx` binary ahead of it in PATH, silently zeroing fingerprint/triage signal (discovered and root-caused during the hybrid provider's own validation run — see memory `project_ollama_hybrid_provider_shipped`).

Confirm in `targets/localhost/localhost/events.jsonl` that `llm_call` events appear for MID-tier phases too this time (e.g. a `hunt` call once triage produces a real, non-trivial-confidence lead) — that's the behavioral proof this provider now covers ground `--provider hybrid` never exercised. If the run raises an exception instead of completing, that itself is the expected/valid outcome for a flaky/unready local model under this provider (see spec's Open Risk) — not a bug to route around.

---

## Self-Review Notes

- **Spec coverage:** `_OllamaCaller` extraction ✅ (Task 1), `OllamaProvider` no-tier-check + no-fallback + empty-result-passthrough ✅ (Task 2, all 4 semantics have dedicated tests), CLI rename (`hybrid`/`ollama` split) ✅ (Task 3), existing `HybridProvider` behavior preserved ✅ (Task 1's regression gate + Task 3 doesn't touch `HybridProvider`'s class body), non-goals respected (no `config.py`/`PHASE_MODELS` change, no retry logic, no health-check) ✅.
- **Placeholder scan:** none found — every step has literal code/commands.
- **Type/interface consistency:** `OllamaProvider.complete()` signature matches `HybridProvider.complete()` and the `LLMProvider` Protocol exactly (`prompt`, `*, model, max_turns=40, timeout=600, tools_on=False, thinking=None`) across all three tasks. `_make_provider` return types match what Task 3's tests assert (`HybridProvider` for `"hybrid"`, `OllamaProvider` for `"ollama"`).
