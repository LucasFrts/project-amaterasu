"""DeepSeek provider: OpenAI-compatible client + the homegrown agentic loop.
Maps any API limit/auth/timeout failure to empty-result (never leaks to a report)."""
from __future__ import annotations

import json
import logging
import os
import time

from amaterasu.agent.deepseek.agent_loop import run_loop
from amaterasu.agent.deepseek.mcp_bridge import McpBridge, human_needed_detail
from amaterasu.agent.deepseek.sandbox import docker_shell_exec
from amaterasu.agent.deepseek.tools import ToolExecutor
from amaterasu.agent.provider import (emit_llm_call_aborted, emit_llm_call_start,
                                      new_call_id)
from amaterasu.agent.scope_gate import ScopeGate
# Re-exported: the single normalization from a configured model id (which may
# carry our own cheap-tier marker, or a retired legacy alias) to the id DeepSeek
# actually serves. Lives in config so llm_cost_usd shares it.
from amaterasu.agent.config import wire_model

_BASE_URL = "https://api.deepseek.com"
_MAX_RETRIES = 3

_log = logging.getLogger(__name__)


class LimitHit(Exception):
    """Terminal API condition (balance/auth/rate) — collapse to empty-result.

    `fatal=True` marks an UNRECOVERABLE account error (insufficient balance / auth):
    every subsequent call will fail too, so the run must fail LOUD (a real alarm +
    honest status), not masquerade as a soft turn-cap that silently caps every hunt
    and emits a bogus scorecard. `reason` is a short machine tag for the health report.
    """

    def __init__(self, msg: str = "", *, fatal: bool = False, reason: str = ""):
        super().__init__(msg)
        self.fatal = fatal
        self.reason = reason


def _build_client():
    from openai import OpenAI

    from amaterasu.agent.config import DS_API_TIMEOUT, load_env
    load_env()                          # pull DEEPSEEK_API_KEY from repo-root .env
    # max_retries=0: the SDK's default (2) RE-ISSUES the request on a read timeout,
    # stacking ~3x the timeout per call (a stalled API socket then blocks ~360s at
    # timeout=120 — the v5 validate hang). We own the retry policy (create_fn retries
    # 429 only), so the per-call bound is exactly DS_API_TIMEOUT.
    return OpenAI(api_key=os.environ.get("DEEPSEEK_API_KEY"), base_url=_BASE_URL,
                  timeout=DS_API_TIMEOUT, max_retries=0)


class DeepSeekProvider:
    def __init__(self, in_scope, *, mcp_config=None, allowed_tools=None,
                 event_log=None, client=None, shell_exec=None):
        # Load .env BEFORE building the MCP bridge: bridge server args resolve
        # ${VARS} (e.g. BURP_MCP_PROXY_JAR) from os.environ, and load_env is
        # otherwise only triggered lazily by _build_client() — too late, so a
        # .env-defined MCP server would be silently skipped as "unresolved".
        from amaterasu.agent.config import load_env
        load_env()
        self._gate = ScopeGate(list(in_scope))
        self._event_log = event_log
        self._client = client
        self._bridge = None
        self.last_thoughts: list = []
        self.last_cost_usd = None
        # Set to the fatal reason the first time an UNRECOVERABLE provider error
        # (402 balance / 401-403 auth) is caught. Once latched, complete_ex returns
        # "" immediately without touching the API — a drained account otherwise
        # re-hits the same 402 on every lead/phase, burning ~20 round-trips, wall
        # clock and a container slot for nothing. A soft turn-cap never latches.
        # Deliberately permanent for the provider's lifetime (one instance per run):
        # a drained/unauthorized account won't self-heal mid-run, so re-probing would
        # just reintroduce the waste this prevents. A mid-run top-up takes a re-run.
        self._fatal: str | None = None
        # Buffers (kind, detail) records emitted here when `event_log is None`
        # at construction time -- the production ordering (`_make_provider`
        # builds this provider before `provider.event_log = elog` wires a real
        # log in, orchestrator.py:1623). Mirrors McpBridge._pending_events
        # (agent/deepseek/mcp_bridge.py): without it, a bridge-construction
        # failure (unparseable JSON, `mcpServers` not an object, a wrong-shaped
        # entry McpBridge itself can't recover from) is swallowed into a bare
        # print() below and NEVER reaches events.jsonl/cost_report/the TUI
        # Health view, no matter when a real log attaches afterwards -- the
        # loudest MCP failure (the bridge not existing at all) would be the
        # only one with zero telemetry, while every per-server skip inside a
        # successfully-built bridge already has one (McpBridge._emit_skip).
        self._pending_events: list[tuple[str, dict]] = []
        if mcp_config is not None:
            try:
                with open(mcp_config) as f:
                    registry = json.load(f)
                self._bridge = McpBridge(registry, allowed_tools=allowed_tools,
                                         event_log=event_log)
            except Exception as exc:
                detail_exc = str(exc)[:120]
                _log.error(f"deepseek: MCP bridge unavailable ({exc})")
                self._record_or_emit(
                    "mcp_server_skipped",
                    {"server": "*", "reason": "bridge-unavailable", "exc": detail_exc})
                self._record_or_emit(
                    "human_needed",
                    # Task 10: routed through `mcp_bridge.py`'s declared
                    # reason -> remedy mapping (imported as
                    # `human_needed_detail`) rather than a hand-rolled
                    # `remedy` literal -- same single source of truth
                    # `arsenal_mcp_required_but_absent` uses.
                    human_needed_detail(
                        "mcp_bridge_unavailable",
                        action="check mcp_config (valid JSON, 'mcpServers' an "
                               "object) -- the whole MCP bridge failed to "
                               "construct, so every mcp__* tool (arsenal, rag, "
                               "replay, burp, …) is unreachable for this run",
                        exc=detail_exc))
        # Production default: run model-authored shell commands inside the arsenal
        # container (host-FS isolation). Tests inject a fake shell_exec; the host
        # default is never reached offline. Network egress stays gated in tools.py.
        self._executor = ToolExecutor(self._gate, mcp_bridge=self._bridge,
                                      allowed=allowed_tools,
                                      shell_exec=shell_exec or docker_shell_exec(),
                                      event_log=event_log)

    def _record_or_emit(self, kind: str, detail: dict) -> None:
        """Emit immediately when a real log is already attached; otherwise
        buffer for the `event_log` setter to drain once one attaches. Never
        raises -- called from inside `__init__`, and a broken event_log must
        not take construction down with it. Mirrors
        `McpBridge._record_or_emit`."""
        if self._event_log is not None:
            try:
                self._event_log.emit(kind, detail=detail)
            except Exception:
                pass
            return
        self._pending_events.append((kind, detail))

    @property
    def event_log(self):
        return self._event_log

    @event_log.setter
    def event_log(self, value):
        # The orchestrator wires the EventLog in after construction
        # (`provider.event_log = elog`, orchestrator.py:1623). Propagate it to
        # the executor so mid-hunt tool_call telemetry actually fires in the
        # real path, AND to the MCP bridge (`attach_event_log`) so the
        # `mcp_server_skipped`/`human_needed` records buffered during the
        # bridge's own __init__ -- which always runs BEFORE this setter is
        # ever called on the production path -- are drained instead of lost
        # (Task 6: a bridge built with no event_log kwarg used to emit
        # nothing, ever, no matter when a log attached afterwards). Also
        # drain THIS provider's own pending buffer (round 2): a failure
        # constructing McpBridge itself -- not caught by the bridge's own
        # buffering, since the bridge never finished building -- is recorded
        # here via `_record_or_emit` and must reach the log the same way.
        self._event_log = value
        if getattr(self, "_executor", None) is not None:
            self._executor._event_log = value
        if getattr(self, "_bridge", None) is not None:
            self._bridge.attach_event_log(value)
        if value is not None and getattr(self, "_pending_events", None):
            pending, self._pending_events = self._pending_events, []
            for kind, detail in pending:
                try:
                    value.emit(kind, detail=detail)
                except Exception:
                    pass

    def _emit_limit(self, marker: str, *, fatal: bool = False, reason: str = "") -> None:
        if self._event_log is None:
            return
        self._event_log.emit("limit_hit", detail={"marker": marker, "fatal": fatal,
                                                   "reason": reason})
        if fatal:
            # An unrecoverable provider error (balance/auth) must surface as a loud
            # health alarm, not a silent soft-cap — so the status/health report says
            # "LLM provider exhausted" instead of a bogus low impact-rate.
            self._event_log.emit("provider_health",
                                 detail={"status": "fatal", "reason": reason or "provider_error",
                                         "marker": marker[:120]})

    def _emit_llm_call(self, model: str, usage_sink: list, thoughts_sink: list,
                       call_id: str | None = None) -> None:
        if self._event_log is None:
            return
        from amaterasu.agent.config import llm_cost_usd
        in_tok = sum(getattr(u, "prompt_tokens", 0) or 0 for u in usage_sink)
        out_tok = sum(getattr(u, "completion_tokens", 0) or 0 for u in usage_sink)
        cache_hit_tok = sum(getattr(u, "prompt_cache_hit_tokens", 0) or 0 for u in usage_sink)
        cache_miss_tok = sum(getattr(u, "prompt_cache_miss_tokens", 0) or 0 for u in usage_sink)
        self._event_log.emit(
            "llm_call",
            host=getattr(self._event_log, "_current_host", None),
            phase=getattr(self._event_log, "_current_phase", None),
            agent_id=getattr(self._event_log, "_current_agent_id", None),
            parent=getattr(self._event_log, "_current_parent_id", None),
            detail={
                "model": model,
                "call_id": call_id,
                "input_tokens": in_tok,
                "output_tokens": out_tok,
                "cache_hit_tokens": cache_hit_tok,
                "cache_miss_tokens": cache_miss_tok,
                "cost_usd": llm_cost_usd(model, in_tok, out_tok,
                                         cache_hit_tokens=cache_hit_tok),
                "num_turns": len(usage_sink),
                "thoughts": thoughts_sink[-15:],
            },
        )

    def _client_or_build(self):
        if self._client is None:
            self._client = _build_client()
        return self._client

    def _make_create_fn(self, model: str, tools: list[dict], thinking):
        enabled, effort = thinking if thinking else (False, "")
        client = self._client_or_build()

        def create_fn(messages):
            kwargs = dict(model=wire_model(model), messages=messages,
                          extra_body={"thinking":
                                      {"type": "enabled" if enabled else "disabled"}})
            if tools:            # omit when empty — the harvest call runs tools-off,
                kwargs["tools"] = tools   # and some APIs reject an empty tools list
            if enabled:
                kwargs["reasoning_effort"] = effort
            for attempt in range(_MAX_RETRIES):
                try:
                    resp = client.chat.completions.create(**kwargs)
                    m = resp.choices[0].message
                    usage = getattr(resp, "usage", None)
                    object.__setattr__(m, "usage", usage)
                    return m
                except LimitHit:
                    raise
                except Exception as exc:               # map openai errors
                    status = getattr(exc, "status_code", None)
                    if status == 429 and attempt < _MAX_RETRIES - 1:
                        time.sleep(2 ** attempt)
                        continue
                    # 402 (insufficient balance) / 401/403 (auth) are UNRECOVERABLE —
                    # retrying or soft-capping is pointless, so fail loud.
                    msg = str(exc)
                    fatal = status in (401, 402, 403) or "insufficient balance" in msg.lower()
                    reason = ("insufficient_balance" if status == 402 or "insufficient balance" in msg.lower()
                              else "auth" if status in (401, 403) else "")
                    raise LimitHit(msg, fatal=fatal, reason=reason)
        return create_fn

    def close(self) -> None:
        """Close the MCP bridge if one was created, terminating spawned subprocesses."""
        bridge = getattr(self, "_bridge", None)
        if bridge is not None:
            bridge.close()

    def complete(self, prompt: str, *, model: str, max_turns: int = 40,
                 timeout: int = 600, tools_on: bool = False, thinking=None) -> str:
        return self.complete_ex(prompt, model=model, max_turns=max_turns,
                                timeout=timeout, tools_on=tools_on,
                                thinking=thinking)[0]

    def complete_ex(self, prompt: str, *, model: str, max_turns: int = 40,
                    timeout: int = 600, tools_on: bool = False,
                    thinking=None) -> tuple[str, int | None]:
        if self._fatal is not None:
            # Already latched on an unrecoverable error — short-circuit, no API call.
            return "", None
        tools = self._executor.schemas()
        create_fn = self._make_create_fn(model, tools, thinking)
        # Tools-off variant for the forced-harvest call: an empty tools list makes
        # the API return a text answer, so a session that ran out of turns while
        # still tool-calling still yields its findings instead of being discarded.
        harvest_fn = self._make_create_fn(model, [], thinking)
        messages = [{"role": "user", "content": prompt}]
        usage_sink: list = []
        thoughts_sink: list = []
        call_id = new_call_id()
        emit_llm_call_start(self._event_log, call_id)
        try:
            text = run_loop(create_fn, self._executor, messages,
                            max_turns=max_turns, timeout=timeout,
                            usage_sink=usage_sink, thoughts_sink=thoughts_sink,
                            harvest_fn=harvest_fn)
        except LimitHit as exc:
            fatal = getattr(exc, "fatal", False)
            self._emit_limit(str(exc), fatal=fatal,
                             reason=getattr(exc, "reason", ""))
            if fatal:
                # Latch so every later call short-circuits (above) instead of
                # re-hitting the same unrecoverable error.
                self._fatal = getattr(exc, "reason", "") or "fatal"
            # Close THIS call's own call_id from this except block, using the
            # local variable — never a shared/global read-back, so a
            # concurrent caller sharing this provider/event log can never
            # retire a different call's id.
            emit_llm_call_aborted(self._event_log, call_id,
                                 reason=getattr(exc, "reason", "") or "limit_hit",
                                 tier="deepseek")
            return "", None
        except Exception as exc:
            # I2: any OTHER raise (network, decode, client timeout, ...)
            # must still close this call_id -- emit_llm_call_aborted's own
            # docstring promises every start ends in exactly one close,
            # "never neither". Without this, the entity reads the
            # misleading "◉ pensando" until liveness's 1800s defense-in-
            # depth ceiling, not because that is the real mechanism.
            emit_llm_call_aborted(self._event_log, call_id,
                                 reason=f"{type(exc).__name__}: {exc}",
                                 tier="deepseek")
            raise

        self.last_thoughts = list(thoughts_sink)
        from amaterasu.agent.config import llm_cost_usd
        in_tok = sum(getattr(u, "prompt_tokens", 0) or 0 for u in usage_sink)
        out_tok = sum(getattr(u, "completion_tokens", 0) or 0 for u in usage_sink)
        self.last_cost_usd = llm_cost_usd(model, in_tok, out_tok)
        self._emit_llm_call(model, usage_sink, thoughts_sink, call_id)
        # num_turns == assistant turns spent, which is len(usage_sink) (one usage
        # record per turn) — the same count _emit_llm_call reports.
        return text, len(usage_sink)
