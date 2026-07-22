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
