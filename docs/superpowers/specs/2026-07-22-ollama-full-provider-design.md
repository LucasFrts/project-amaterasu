# Ollama Full Provider — Design

**Date:** 2026-07-22
**Status:** approved-for-planning

## Goal

A second, validation-only provider — `OllamaProvider` — that routes **every**
tier (CHEAP/MID/HEAVY, i.e. triage, report, hunt regardless of confidence,
cve_analyst, validate, senior consult) to the local Ollama model
(`qwen3.5:9b` by default, same `OLLAMA_MODEL`/`OLLAMA_BASE_URL` config as the
existing `HybridProvider`), with **no fallback to DeepSeek**. Any Ollama
failure (connection error, timeout, empty result) propagates as a real
exception.

Purpose: measure the local model's real hunt-quality end to end, on a
target we already validated the hybrid path against (`--provider ollama`,
pre-rename — see
`docs/superpowers/specs/2026-07-22-ollama-hybrid-provider-design.md`, now
merged to main). This is a local research/validation tool, not a production
default. `HybridProvider` stays the production choice unless `OllamaProvider`
runs prove the 9B model matches or beats DeepSeek on real leads — that
promotion decision is out of scope for this design.

## Non-goals

- No change to `HybridProvider`'s existing behavior (partial-tier +
  DeepSeek fallback) — it keeps shipping unchanged, just under the renamed
  `--provider hybrid` (see Refactor section below).
- No change to `PHASE_MODELS`, `model_for()`, `pick()`, or any model-id
  string in `config.py` — this provider ignores the tier distinction
  entirely at the routing layer, same principle as the hybrid design (no
  new phase-model wiring, provider-layer only).
- No change to `--model` override semantics: an explicit `--model` still
  bypasses provider-level routing (unaffected either way, since
  `OllamaProvider` doesn't look at `model` to decide *whether* to call
  Ollama — it always does).
- No health-check/probe of Ollama at run start (same as hybrid).
- No new scope-gate/egress logic for the LLM inference call itself (same
  as hybrid — the call is localhost traffic, not attack traffic).
- No retry logic on the Ollama call (one attempt, same as hybrid) — a
  no-fallback provider retrying internally would blur "did the model fail"
  vs. "did the call fail," which is exactly what this tool needs to expose
  cleanly.
- Not wired into the eval harness's scoring/CI path — invoked manually via
  `--provider ollama`, same manual pattern used to validate the hybrid
  path.

## Architecture

Refactor `agent/ollama_provider.py` to extract the logic both providers
share into a private base, then add `OllamaProvider` as a second, thin
class alongside the existing `HybridProvider`:

```python
class _OllamaCaller:
    """Shared Ollama-call plumbing: client construction, the run_loop/tool-
    executor wiring, and llm_call telemetry. Not itself an LLMProvider —
    HybridProvider and OllamaProvider each define complete() on top of this."""

    def __init__(self, deepseek, *, base_url: str, model: str, client=None,
                 event_log=None):
        self._deepseek = deepseek       # unmodified; owns ToolExecutor + MCP bridge
        self._executor = deepseek._executor
        self._base_url = base_url
        self._ollama_model = model
        self._client = client
        self._event_log = event_log

    # event_log property (cascades to self._deepseek), last_cost_usd,
    # last_thoughts, close() -> self._deepseek.close(): identical to
    # HybridProvider's current implementation, moved here unchanged.

    def _client_or_build(self): ...      # unchanged, moved from HybridProvider
    def _make_create_fn(self, tools): ... # unchanged, moved from HybridProvider
    def _emit_llm_call(self, usage_sink, thoughts_sink): ... # unchanged, moved
    def _complete_ollama(self, prompt, *, max_turns, timeout): ... # unchanged, moved


class HybridProvider(_OllamaCaller):
    def complete(self, prompt, *, model, max_turns=40, timeout=600,
                 tools_on=False, thinking=None) -> str:
        if model == MODEL_CHEAP:
            try:
                text = self._complete_ollama(prompt, max_turns=max_turns,
                                              timeout=timeout)
                if text and text.strip():
                    return text
            except Exception:
                pass
        return self._deepseek.complete(prompt, model=model, max_turns=max_turns,
                                        timeout=timeout, tools_on=tools_on,
                                        thinking=thinking)


class OllamaProvider(_OllamaCaller):
    def complete(self, prompt, *, model, max_turns=40, timeout=600,
                 tools_on=False, thinking=None) -> str:
        # No tier check, no try/except: every call goes to Ollama, and any
        # failure (connection error, timeout, empty/whitespace result) is a
        # real exception raised to the caller — this provider exists to
        # expose the local model's true behavior, not paper over it.
        return self._complete_ollama(prompt, max_turns=max_turns, timeout=timeout)
```

Both still construct `self._deepseek = DeepSeekProvider(...)` purely for its
`._executor` (scope-gate, MCP bridge, tool schemas) — `OllamaProvider` never
calls `self._deepseek.complete()`, but still needs the shared executor for
identical tool-calling/sandbox routing, and still needs `close()` to
terminate the wrapped provider's MCP bridge subprocesses (the leak this repo
already fixed once for `HybridProvider` — the fix lives in `_OllamaCaller`
now, so both providers get it for free).

An empty/whitespace-only Ollama result under `OllamaProvider` is **not**
treated as failure the way it is for `HybridProvider` — there's nothing to
fall back to, so `_complete_ollama`'s return value (even if empty) is
returned as-is to the caller, which already treats an empty LLM response as
"no signal" at the call site (same as any other empty completion today).

## Config

No new config. Reuses `OLLAMA_BASE_URL` / `OLLAMA_MODEL` / `OLLAMA_API_TIMEOUT`
from `agent/config.py` (added for the hybrid provider) — swapping the local
model later is already just `OLLAMA_MODEL=qwen4:9b` in `.env`, no code change.

## Refactor: `--provider ollama` renames to mean 100%-local

The name `ollama` should mean "actually Ollama" — a partial/fallback-to-DeepSeek
provider calling itself `ollama` is a semantic bug now that a genuine full-local
provider exists. So this design also renames the CLI's provider strings:

| CLI value | Before this design | After this design |
|---|---|---|
| `ollama` | `HybridProvider` (CHEAP→Ollama, MID/HEAVY→DeepSeek, fallback) | `OllamaProvider` (**new**, 100% local, no fallback) |
| `hybrid` | *(did not exist)* | `HybridProvider` (unchanged behavior, renamed slot) |

`HybridProvider`'s class name, file (`agent/ollama_provider.py`), and internal
behavior are unchanged — only the CLI-facing string it's bound to moves from
`"ollama"` to `"hybrid"`. This is a breaking rename for anyone already invoking
`--provider ollama` expecting hybrid behavior (this repo, pre-1.0, no external
scripts depend on it — acceptable to break outright, not deprecate).

## CLI wiring (`agent/orchestrator.py`)

`--provider` choices become `["deepseek", "claude-code", "hybrid", "ollama"]`
(drops the old bare `"ollama"`-means-hybrid mapping). `_make_provider`:

```python
if name == "hybrid":
    from amaterasu.agent.config import OLLAMA_BASE_URL, OLLAMA_MODEL
    from amaterasu.agent.deepseek.provider import DeepSeekProvider
    from amaterasu.agent.ollama_provider import HybridProvider
    ds = DeepSeekProvider(in_scope, mcp_config=mcp_config, allowed_tools=allowed_tools)
    return HybridProvider(ds, base_url=OLLAMA_BASE_URL, model=OLLAMA_MODEL)
if name == "ollama":
    from amaterasu.agent.config import OLLAMA_BASE_URL, OLLAMA_MODEL
    from amaterasu.agent.deepseek.provider import DeepSeekProvider
    from amaterasu.agent.ollama_provider import OllamaProvider
    ds = DeepSeekProvider(in_scope, mcp_config=mcp_config, allowed_tools=allowed_tools)
    return OllamaProvider(ds, base_url=OLLAMA_BASE_URL, model=OLLAMA_MODEL)
raise ValueError(f"unknown provider '{name}' (have: deepseek, claude-code, hybrid, ollama)")
```

Existing tests that assert `_make_provider("ollama", ...)` returns a
`HybridProvider` (from the prior design, already merged to main) must be
updated to assert `_make_provider("hybrid", ...)` instead — this is a required
part of this design's implementation, not an incidental test fix.

## Testing

New tests in `agent/tests/test_ollama_provider.py` (alongside the existing
`HybridProvider` tests, reusing the same fake-client fixtures):

1. `OllamaProvider` with `model=MODEL_CHEAP` → Ollama client called, DeepSeek
   client never touched.
2. `OllamaProvider` with `model=MODEL_MID` (e.g. `DS_PRO`) → **still** routes
   to Ollama (no tier check) — this is the behavioral delta vs. `HybridProvider`
   and needs its own explicit assertion.
3. Ollama client raises → the exception propagates out of `.complete()`
   (assert via `pytest.raises`), DeepSeek's `.complete()` is never called.
4. Ollama returns an empty string → `.complete()` returns the empty string
   (not an exception, not a DeepSeek call) — documents the "no signal, not a
   failure" distinction from finding #2 above.
5. Tool-calling round-trip through the shared `ToolExecutor` (same fixture
   style as the existing `test_tool_call_round_trips_through_shared_executor`)
   — confirms `OllamaProvider` gets identical scope-gate/sandbox routing.
6. `close()` / `last_cost_usd` / `last_thoughts` still delegate to the
   wrapped `DeepSeekProvider` (regression coverage for the shared base,
   mirrors the existing `HybridProvider` tests for the same properties).

Existing `HybridProvider` tests must still pass unchanged after the
`_OllamaCaller` extraction (they exercise the shared base indirectly) —
the refactor is a pure move, not a behavior change for `HybridProvider`.

`agent/tests/test_orchestrator.py` gets one new case: `_make_provider("ollama", ...)`
returns an `OllamaProvider` wrapping a `DeepSeekProvider`.

## Open risk (tracked, not blocking)

No fallback means a flaky/overloaded local Ollama can fail an entire run
outright (a phase-level exception, not a degraded call) — that's the
intended tradeoff for a validation tool: a swallowed failure would corrupt
the very measurement this provider exists to produce. Anyone running
`--provider ollama` against a real hunt should expect harder failures than
`--provider hybrid`, and treat a crashed run as a real data point (model not
ready), not a bug to route around.
