# Ollama Hybrid Provider — Design

**Date:** 2026-07-22
**Status:** approved-for-planning

## Goal

Route the MODEL_CHEAP tier (triage, report, hunt-with-no-signal/root) to a local
Ollama model (`qwen3.5:9b`, OpenAI-compatible API — see
https://github.com/ollama/ollama/blob/main/docs/api.md) instead of DeepSeek, to:

- cut paid-API cost on the highest-volume, lowest-judgment tier
- exercise a more autonomous, tool-driving local model as a step toward a
  more capable/efficient in-house hunt loop
- keep MID/HEAVY (cve_analyst, validate, hunt-with-signal, senior consult)
  on DeepSeek unchanged — those phases require impact judgment the 9B local
  model hasn't been vetted for yet

This is phase 1 of a broader "reduce paid-API dependency" effort. Widening to
MID/HEAVY is an explicit future step, not in this design.

## Non-goals

- No change to MID/HEAVY routing, senior consult, or `--model` override
  behavior (an explicit `--model` still forces one id everywhere, bypassing
  the hybrid path entirely).
- No health-check/probe of Ollama at run start. No new scope-gate or egress
  logic — the LLM inference call itself is localhost traffic, not attack
  traffic, and stays outside `ScopeGate`/egress tiers (those still govern the
  tools the agent drives, unchanged).
- No new prompt/persona content for the local model — same prompts, same
  `ToolExecutor`, same MCP hands as DeepSeek.

## Architecture

New composed provider, `HybridProvider` (new file `agent/ollama_provider.py`),
implementing the existing `LLMProvider` protocol (`agent/provider.py`). It does
**not** subclass or edit `DeepSeekProvider` — it wraps one:

```python
class HybridProvider:
    def __init__(self, deepseek: DeepSeekProvider, *, base_url: str, model: str,
                 client=None, event_log=None):
        self._deepseek = deepseek       # unmodified, owns the ToolExecutor
        self._ollama_model = model
        self._base_url = base_url
        self._client = client           # injectable for tests
        self.event_log = event_log

    def complete(self, prompt, *, model, max_turns=40, timeout=600,
                 tools_on=False, thinking=None) -> str:
        if model == MODEL_CHEAP:
            try:
                text = self._complete_ollama(prompt, max_turns=max_turns,
                                              timeout=timeout, tools_on=tools_on,
                                              thinking=thinking)
                if text.strip():
                    return text
            except Exception:
                pass   # any failure -> fall through to DeepSeek, no retry
        return self._deepseek.complete(prompt, model=model, max_turns=max_turns,
                                        timeout=timeout, tools_on=tools_on,
                                        thinking=thinking)
```

`_complete_ollama` reuses `agent/deepseek/agent_loop.py::run_loop` (already
generic over any `create_fn`/`ToolExecutor`) with the **same** `ToolExecutor`
instance the wrapped `DeepSeekProvider` built (`self._deepseek._executor`,
exposed as a small `executor` property if needed) — so scope-gate, MCP bridge,
and docker sandbox tool-calling are identical to the DeepSeek path, no
duplicated wiring. `create_fn` for Ollama builds an `openai.OpenAI` client
pointed at `base_url` with a dummy api key (Ollama's OpenAI-compat endpoint
doesn't check it), `model=self._ollama_model`, one attempt, timeout ~30-60s.

Only the CHEAP tier ever reaches `_complete_ollama`; MID/HEAVY calls go
straight to `self._deepseek.complete(...)` unchanged. If `--model` forces an
id, `model_for()`/`pick()` never returns `MODEL_CHEAP` for that run, so the
hybrid branch naturally never triggers — no special-casing needed.

## Config (`agent/config.py`)

```python
OLLAMA_BASE_URL = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434/v1")
OLLAMA_MODEL    = os.environ.get("OLLAMA_MODEL", "qwen3.5:9b")
```
Read via the existing zero-dependency `load_env()` — same mechanism as
`DEEPSEEK_API_KEY`. `.env.example` gets both, commented, with the defaults
shown as examples. No change to `PHASE_MODELS`, `model_for()`, or any model-id
string — routing lives entirely in the provider layer.

## CLI wiring (`agent/orchestrator.py`)

`--provider` choices gain `"ollama"`. `_make_provider`:

```python
if name == "ollama":
    from amaterasu.agent.deepseek.provider import DeepSeekProvider
    from amaterasu.agent.ollama_provider import HybridProvider
    ds = DeepSeekProvider(in_scope, mcp_config=mcp_config, allowed_tools=allowed_tools)
    return HybridProvider(ds, base_url=OLLAMA_BASE_URL, model=OLLAMA_MODEL)
raise ValueError(f"unknown provider '{name}' (have: deepseek, claude-code, ollama)")
```

## Fallback semantics

Per-call, no prior health-check, no retry loop: one attempt at Ollama; any
exception (connection refused, timeout, HTTP error) OR an empty/whitespace-only
result is treated as failure and falls through to `DeepSeekProvider.complete()`
with the same `model` id (`MODEL_CHEAP` = `deepseek-v4-flash`) — identical to
today's behavior when Ollama isn't in the picture at all. A mid-run Ollama
crash therefore degrades that one call's cost/latency, never the run's
correctness.

## Telemetry / cost

The Ollama-served call emits the existing `llm_call` event with
`model=OLLAMA_MODEL` (e.g. `"qwen3.5:9b"`). `LLM_PRICING_PER_1M` has no entry
for it, so `llm_cost_usd()` already returns `None` for unknown models (existing
behavior) — the cost dashboard shows "—" instead of a wrong dollar figure. A
fallback call emits the normal `deepseek-v4-flash` event with its real cost.
The two are distinguishable purely by the event's `model` field; no new event
schema needed. `cost_report.py` needs no change to keep working (already
handles `cost_usd: None`).

## Testing

New `agent/tests/test_ollama_provider.py`:
1. Ollama success (fake client returns tool-free text) → no DeepSeek call.
2. Ollama raises → `DeepSeekProvider.complete` called with the same `model`/args.
3. Ollama returns empty string → falls through to DeepSeek.
4. `model != MODEL_CHEAP` (e.g. `DS_PRO`) → Ollama never touched, straight to DeepSeek.
5. Tool-calling round-trip through the shared `ToolExecutor` (fake shell_exec,
   same fixture style as `test_deepseek_provider.py`) — confirms scope-gate and
   sandbox routing are identical to the DeepSeek path.

`agent/tests/test_orchestrator.py` (or wherever `_make_provider` is covered
today) gets one case: `_make_provider("ollama", ...)` returns a `HybridProvider`
wrapping a `DeepSeekProvider`.

## Open risk (tracked, not blocking)

`qwen3.5:9b`'s OpenAI-compat tool-calling support under Ollama hasn't been
empirically verified against this codebase's tool-schema shape (see
`ToolExecutor.schemas()`). If it turns out unreliable (ignores `tools`,
malformed calls), the existing per-call fallback already contains the blast
radius to "this one call pays the DeepSeek cost instead" — no code change
needed to stay safe. Confirming actual tool-calling quality is a task for the
implementation/eval phase, not this design.
