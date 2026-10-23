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

See docs/superpowers/specs/2026-07-22-ollama-hybrid-provider-design.md,
docs/superpowers/specs/2026-07-22-ollama-full-provider-design.md, and
docs/superpowers/specs/2026-07-22-ollama-empty-response-fix-design.md.
Talks to Ollama's NATIVE /api/chat endpoint (not the OpenAI-compat /v1 shim,
which silently drops think/num_ctx/num_predict and starves thinking models of
output budget): https://github.com/ollama/ollama/blob/main/docs/api.md
"""
from __future__ import annotations

import json
import time
import urllib.request
from types import SimpleNamespace

from amaterasu.agent.config import (LOCAL_DEAD_CONSECUTIVE_CAP, MODEL_CHEAP,
                                    MODEL_HAIKU_FALLBACK, OLLAMA_API_TIMEOUT,
                                    OLLAMA_CTX_SAFETY_MARGIN, OLLAMA_NUM_CTX,
                                    OLLAMA_NUM_PREDICT, llm_cost_usd)
from amaterasu.agent.deepseek.agent_loop import run_loop
from amaterasu.agent.provider import emit_llm_call_aborted, emit_llm_call_start, new_call_id


def _default_post(url: str, body: dict) -> dict:
    data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=OLLAMA_API_TIMEOUT) as resp:
        return json.loads(resp.read())


def _serialize_messages(messages: list) -> list[dict]:
    """run_loop appends the raw object create_fn returned (a SimpleNamespace
    from _adapt_message on turn 2+) straight into `messages`, then replays the
    whole list on the next turn. json.dumps can't serialize a SimpleNamespace,
    so every non-dict entry is converted back to Ollama's native assistant-
    message dict shape before the request body is built."""
    out = []
    for m in messages:
        if isinstance(m, dict):
            out.append(m)
            continue
        entry = {"role": "assistant", "content": m.content or ""}
        if m.tool_calls:
            entry["tool_calls"] = [
                {"function": {"name": tc.function.name,
                             "arguments": json.loads(tc.function.arguments or "{}")}}
                for tc in m.tool_calls
            ]
        out.append(entry)
    return out


def _adapt_message(resp: dict):
    msg = resp.get("message") or {}
    raw_calls = msg.get("tool_calls") or []
    tool_calls = [
        SimpleNamespace(
            id=f"call_{i}",
            function=SimpleNamespace(
                name=tc.get("function", {}).get("name", ""),
                arguments=json.dumps(tc.get("function", {}).get("arguments") or {})))
        for i, tc in enumerate(raw_calls)
    ] or None
    return SimpleNamespace(
        content=msg.get("content", "") or "",
        tool_calls=tool_calls,
        reasoning_content=msg.get("thinking", "") or "",
        usage=SimpleNamespace(
            prompt_tokens=resp.get("prompt_eval_count", 0) or 0,
            completion_tokens=resp.get("eval_count", 0) or 0))


def local_health_check(*, base_url: str, model: str, post_fn=None,
                       timeout: int = 10) -> dict:
    """Probe the local model in-flow: send one tiny chat and report whether it
    actually served. Never raises — a daemon that is up but cannot load the
    model (the live CUDA-OOM -> HTTP 500) must come back ok=False with the error,
    not an exception. Reusable as a preflight/diagnostic and by the live test.
    Returns {ok, served, secs, error, model}."""
    base = base_url.rstrip("/")
    if base.endswith("/v1"):
        base = base[:-len("/v1")]
    url = base + "/api/chat"
    body = {"model": model,
            "messages": [{"role": "user", "content": "Reply with one word: PONG"}],
            "stream": False, "think": False}
    t0 = time.time()
    try:
        if post_fn is not None:
            resp = post_fn(url, body)
        else:
            data = json.dumps(body).encode()
            req = urllib.request.Request(url, data=data, method="POST",
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                resp = json.loads(r.read())
        text = _adapt_message(resp).content
        if text and text.strip():
            return {"ok": True, "served": "ollama", "secs": round(time.time() - t0, 2),
                    "error": None, "model": model}
        return {"ok": False, "served": None, "secs": round(time.time() - t0, 2),
                "error": "empty response", "model": model}
    except Exception as exc:
        return {"ok": False, "served": None, "secs": round(time.time() - t0, 2),
                "error": repr(exc)[:200], "model": model}


class _OllamaCaller:
    """Shared Ollama-call plumbing. Not itself an LLMProvider — HybridProvider
    and OllamaProvider each define complete() on top of this."""

    def __init__(self, deepseek, *, base_url: str, model: str, post_fn=None,
                 event_log=None):
        self._deepseek = deepseek
        self._executor = deepseek._executor
        self._base_url = base_url
        self._ollama_model = model
        self._post_fn = post_fn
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

    def _chat_url(self) -> str:
        base = self._base_url.rstrip("/")
        if base.endswith("/v1"):
            base = base[:-len("/v1")]
        return base + "/api/chat"

    def _post_or_build(self):
        if self._post_fn is None:
            self._post_fn = _default_post
        return self._post_fn

    def _make_create_fn(self, tools: list[dict]):
        post_fn = self._post_or_build()
        url = self._chat_url()

        def create_fn(messages):
            body = {"model": self._ollama_model,
                    "messages": _serialize_messages(messages),
                    "stream": False, "think": False,
                    "options": {"num_ctx": OLLAMA_NUM_CTX,
                                "num_predict": OLLAMA_NUM_PREDICT}}
            if tools:
                body["tools"] = tools
            return _adapt_message(post_fn(url, body))
        return create_fn

    def _emit_llm_call(self, usage_sink: list, thoughts_sink: list,
                       call_id: str | None = None) -> None:
        if self._event_log is None:
            return
        in_tok = sum(getattr(u, "prompt_tokens", 0) or 0 for u in usage_sink)
        out_tok = sum(getattr(u, "completion_tokens", 0) or 0 for u in usage_sink)
        self._event_log.emit(
            "llm_call",
            host=getattr(self._event_log, "_current_host", None),
            phase=getattr(self._event_log, "_current_phase", None),
            agent_id=getattr(self._event_log, "_current_agent_id", None),
            parent=getattr(self._event_log, "_current_parent_id", None),
            detail={"model": self._ollama_model, "call_id": call_id,
                    "input_tokens": in_tok,
                    "output_tokens": out_tok,
                    "cost_usd": llm_cost_usd(self._ollama_model, in_tok, out_tok),
                    "num_turns": len(usage_sink),
                    "thoughts": thoughts_sink[-15:]})

    def _complete_ollama(self, prompt: str, *, max_turns: int,
                         timeout: int) -> tuple[str, int]:
        tools = self._executor.schemas()
        create_fn = self._make_create_fn(tools)
        harvest_fn = self._make_create_fn([])
        messages = [{"role": "user", "content": prompt}]
        usage_sink: list = []
        thoughts_sink: list = []
        call_id = new_call_id()
        emit_llm_call_start(self._event_log, call_id)
        # num_ctx bounds prompt+generation TOGETHER, and Ollama's native /api/chat
        # truncates silently (no error) from the front when a turn's prompt
        # crosses it — the worst failure mode, since it can drop the system/skill
        # prompt without the model or telemetry ever noticing. Stop issuing turns
        # once a turn's own prompt_tokens gets within OLLAMA_CTX_SAFETY_MARGIN of
        # the real ceiling and harvest what's been observed so far instead.
        token_budget = OLLAMA_NUM_CTX - OLLAMA_NUM_PREDICT - OLLAMA_CTX_SAFETY_MARGIN
        try:
            text = run_loop(create_fn, self._executor, messages, max_turns=max_turns,
                            timeout=timeout, usage_sink=usage_sink,
                            thoughts_sink=thoughts_sink, harvest_fn=harvest_fn,
                            token_budget=token_budget)
        except Exception:
            # Close THIS call's own call_id from this except block (a local
            # variable, never shared/global state) before re-raising —
            # HybridProvider's own except Exception: reason="exception"
            # still fires unchanged on the re-raise below; it does nothing
            # telemetry-special itself. A concurrent caller sharing this
            # provider/event log (HUNT_WAVE_WIDTH>1) can never retire a
            # different call's id this way, since each call only ever
            # touches the id it itself generated.
            emit_llm_call_aborted(self._event_log, call_id, reason="exception",
                                 tier="ollama")
            raise
        # Mirror DeepSeekProvider's own bookkeeping onto the wrapped instance so
        # last_cost_usd/last_thoughts read-through is meaningful for calls
        # actually served by Ollama, not just DeepSeek fallback/non-cheap calls.
        in_tok = sum(getattr(u, "prompt_tokens", 0) or 0 for u in usage_sink)
        out_tok = sum(getattr(u, "completion_tokens", 0) or 0 for u in usage_sink)
        self._deepseek.last_cost_usd = llm_cost_usd(self._ollama_model, in_tok, out_tok)
        self._deepseek.last_thoughts = list(thoughts_sink)
        self._emit_llm_call(usage_sink, thoughts_sink, call_id)
        # num_turns == assistant turns spent == len(usage_sink) (one per turn).
        return text, len(usage_sink)


class HybridProvider(_OllamaCaller):
    def __init__(self, *args, alternate_fallback: bool = False,
                haiku_delegate=None, haiku_model: str = MODEL_HAIKU_FALLBACK,
                **kwargs):
        super().__init__(*args, **kwargs)
        # Consecutive cheap-tier calls that fell back from a dead local model.
        self._local_dead_streak = 0
        self._local_health_warned = False
        # Circuit-breaker: once the streak reaches LOCAL_DEAD_CONSECUTIVE_CAP the
        # local tier latches OFF for the rest of the run — every later cheap call
        # goes straight to DeepSeek with no local probe. Sticky by design: no local
        # attempt is made once latched, so a later success can't un-latch it.
        self._local_latched_off = False
        # Opt-in only (default OFF) — every existing call site (e.g.
        # orchestrator.py's single HybridProvider(ds, base_url=..., model=...)
        # construction) is unaffected and keeps today's single-DeepSeek-fallback
        # behavior byte-identical. Set True by a caller (explore_bot's own
        # HybridProvider instance) that wants the operator-decided
        # deepseek-flash/haiku alternation once the breaker latches — see
        # docs/superpowers/specs/2026-10-21-qwen-active-exploration-bots-design.md,
        # "Decisions" (Circuit-breaker fallback).
        self._alternate_fallback = alternate_fallback
        self._haiku_model = haiku_model
        # Lazily constructed only if alternation is actually requested, so a
        # non-opted-in instance never touches ClaudeCodeProvider/the claude CLI.
        if alternate_fallback and haiku_delegate is None:
            from amaterasu.agent.provider import ClaudeCodeProvider
            haiku_delegate = ClaudeCodeProvider(event_log=self._event_log)
        self._haiku_delegate = haiku_delegate
        # Toggles which fallback delegate serves the next post-latch call —
        # incremented only while alternation is active, so the sequence is
        # deterministic (deepseek, haiku, deepseek, haiku, ...).
        self._fallback_alt_toggle = 0

    def _emit_provider_health(self) -> None:
        """Loud, run-visible alarm that the local tier is dead and every cheap
        call is silently billing DeepSeek. Swallowed like _record — telemetry
        must never break a hunt."""
        try:
            log = self._event_log
            if log is not None:
                log.subsystem("provider_health", local_dead=True,
                              consecutive=self._local_dead_streak,
                              model=self._ollama_model)
        except Exception:
            pass

    def _emit_latch(self) -> None:
        """One-shot, run-visible marker for the exact call the run gave up on the
        local tier — distinct from the health alarm so the trace shows WHEN the
        breaker tripped. Swallowed like _record — telemetry must never break a hunt."""
        try:
            log = self._event_log
            if log is not None:
                log.subsystem("provider_hybrid_latch", local_dead=True,
                              consecutive=self._local_dead_streak,
                              model=self._ollama_model)
        except Exception:
            pass

    def _record(self, served: str, reason: str) -> None:
        """Make the silent fallback measurable. Without this counter a hybrid run
        with a dead/absent Ollama is indistinguishable in the trace from one the
        local model actually served — every call just lands on DeepSeek. Telemetry
        may never break a hunt, so any failure here is swallowed."""
        try:
            log = self._event_log
            if log is not None:
                log.subsystem("provider_hybrid", served=served, reason=reason,
                              model=self._ollama_model)
        except Exception:
            pass

    def complete(self, prompt: str, *, model: str, max_turns: int = 40,
                timeout: int = 600, tools_on: bool = False, thinking=None) -> str:
        return self.complete_ex(prompt, model=model, max_turns=max_turns,
                                timeout=timeout, tools_on=tools_on,
                                thinking=thinking)[0]

    def complete_ex(self, prompt: str, *, model: str, max_turns: int = 40,
                    timeout: int = 600, tools_on: bool = False,
                    thinking=None) -> tuple[str, int | None]:
        reason = "tier"
        if model == MODEL_CHEAP and self._local_latched_off:
            reason = "latched_off"   # breaker tripped earlier this run: no local probe
        elif model == MODEL_CHEAP:
            try:
                text, turns = self._complete_ollama(prompt, max_turns=max_turns,
                                                    timeout=timeout)
                if text and text.strip():
                    self._record("ollama", "ok")
                    self._local_dead_streak = 0        # local is alive again
                    self._local_health_warned = False
                    return text, turns
                reason = "empty"
                # The attempt genuinely completed (no raise) — _complete_ollama's
                # own _emit_llm_call already ran unconditionally after run_loop
                # returned, closing this call_id normally. This is NOT an
                # abandonment: it ran, took wall-clock, and the fallback below
                # opens its own separate, fully paired call. Nothing special
                # needed here.
            except Exception:
                reason = "exception"   # any failure -> DeepSeek, no retry
                # _complete_ollama already closed its own call_id with
                # llm_call_aborted from its own except block (see there) before
                # re-raising this — using its own local call_id, never a
                # shared/global read-back, so this wrapper does nothing
                # telemetry-special on the way to falling through below.
        if reason in ("empty", "exception"):   # a cheap-tier local failure, not a tier skip
            self._local_dead_streak += 1
            if (self._local_dead_streak >= LOCAL_DEAD_CONSECUTIVE_CAP
                    and not self._local_health_warned):
                self._emit_provider_health()
                self._local_health_warned = True
            if (self._local_dead_streak >= LOCAL_DEAD_CONSECUTIVE_CAP
                    and not self._local_latched_off):
                self._local_latched_off = True        # trip the breaker: deepseek-only now
                self._emit_latch()
        # Alternation applies to every cheap-tier call once latched (the trip call
        # itself and every later "latched_off" call alike), never to a non-cheap
        # "tier" call — _local_latched_off is the persistent flag, not the
        # empty/exception block's local one-shot streak check above.
        if model == MODEL_CHEAP and self._local_latched_off and self._alternate_fallback:
            use_haiku = self._fallback_alt_toggle % 2 == 1
            self._fallback_alt_toggle += 1
            if use_haiku:
                self._record("haiku", reason)
                return self._haiku_delegate.complete(
                    prompt, model=self._haiku_model, max_turns=max_turns,
                    timeout=timeout, tools_on=tools_on, thinking=thinking), None
        self._record("deepseek", reason)
        # Defensive: the wrapped deepseek has complete_ex in production, but a
        # child stubbed with only complete() (some tests) still works — degrade to
        # (text, None) exactly like FallbackProvider does.
        ds_complete_ex = getattr(self._deepseek, "complete_ex", None)
        if ds_complete_ex is not None:
            return ds_complete_ex(prompt, model=model, max_turns=max_turns,
                                  timeout=timeout, tools_on=tools_on,
                                  thinking=thinking)
        return self._deepseek.complete(prompt, model=model, max_turns=max_turns,
                                       timeout=timeout, tools_on=tools_on,
                                       thinking=thinking), None


class OllamaProvider(_OllamaCaller):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._singlemodel_logged = False

    def complete(self, prompt: str, *, model: str, max_turns: int = 40,
                timeout: int = 600, tools_on: bool = False, thinking=None) -> str:
        return self.complete_ex(prompt, model=model, max_turns=max_turns,
                                timeout=timeout, tools_on=tools_on,
                                thinking=thinking)[0]

    def complete_ex(self, prompt: str, *, model: str, max_turns: int = 40,
                    timeout: int = 600, tools_on: bool = False,
                    thinking=None) -> tuple[str, int | None]:
        # Full-local serves its one fixed model regardless of the per-phase policy
        # model (config has a single OLLAMA_MODEL). That is intended, but log it
        # ONCE the first time a phase asks for a different id, so the ignored
        # routing is explicit in the trace, not a silent swallow.
        if (model != self._ollama_model and not self._singlemodel_logged
                and self._event_log is not None):
            try:
                self._event_log.subsystem("provider_local_singlemodel",
                                          requested=model, served=self._ollama_model)
            except Exception:
                pass
            self._singlemodel_logged = True
        # No tier check, no try/except: every call goes to Ollama, and any
        # failure (connection error, timeout, empty/whitespace result) is a
        # real exception raised to the caller — this provider exists to
        # expose the local model's true behavior, not paper over it.
        return self._complete_ollama(prompt, max_turns=max_turns, timeout=timeout)
