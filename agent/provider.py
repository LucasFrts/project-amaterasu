"""Pluggable LLM provider — decouples the orchestrator from claude -p."""
from __future__ import annotations

import json
import os
import subprocess
import uuid
from typing import Protocol

from amaterasu.agent.mcp.rooting import ensure_import_root_env


class LLMProvider(Protocol):
    def complete(self, prompt: str, *, model: str, max_turns: int,
                 timeout: int, tools_on: bool, thinking=None) -> str: ...

    # Optional: the same call, but also surfacing the number of agent turns the
    # provider used (what claude -p reports as num_turns / the number of
    # assistant turns a DeepSeek/Ollama loop spent). run_agent prefers this when
    # present so `turns_used` reaches the hunt verdict; a provider that only
    # implements complete() still works (turns_used degrades to None).
    def complete_ex(self, prompt: str, *, model: str, max_turns: int,
                    timeout: int, tools_on: bool,
                    thinking=None) -> tuple[str, int | None]: ...


# Usage/auth notices claude -p may emit instead of doing work. They must never be
# parsed as agent output (would corrupt reports / fabricate findings).
_LIMIT_MARKERS = ("session limit", "usage limit", "rate limit",
                  "resets ", "please run /login", "invalid api key",
                  "credit balance is too low")


def _matched_marker(text: str) -> str | None:
    t = (text or "").strip().lower()
    for m in _LIMIT_MARKERS:
        if m in t:
            return m
    return None


def _is_limit_text(text: str) -> bool:
    return _matched_marker(text) is not None


def new_call_id() -> str:
    """Short id pairing one llm_call_start with its closing llm_call. Shared
    across providers (deepseek/provider.py, ollama_provider.py import this)
    so every provider's open/close pair uses the same id shape."""
    return uuid.uuid4().hex[:12]


def emit_llm_call_start(event_log, call_id: str) -> None:
    """Open half of the llm_call_start/llm_call pair. Emitted BEFORE the
    request so an agent sitting in a long inference — or one that dies
    mid-call — still leaves a trace that distinguishes "thinking" from
    "stalled" (liveness.py pairs this with the closing llm_call by call_id).
    A no-op when event_log is None, same as every other provider emission."""
    if event_log is None:
        return
    event_log.emit("llm_call_start",
                    host=getattr(event_log, "_current_host", None),
                    phase=getattr(event_log, "_current_phase", None),
                    agent_id=getattr(event_log, "_current_agent_id", None),
                    parent=getattr(event_log, "_current_parent_id", None),
                    detail={"call_id": call_id})


def emit_llm_call_aborted(event_log, call_id: str, *, reason: str, tier: str) -> None:
    """Closes a llm_call_start whose attempt was ABANDONED by a RAISE — the
    inner provider's own except/finally block calls this with the SAME
    call_id it generated as a local variable moments earlier, right before
    propagating the failure up to a delegation wrapper (HybridProvider's
    local-tier failure, FallbackProvider's primary failure) that falls
    through to a different child. No shared/global state is read: the id
    comes straight from the failing call's own stack frame, so concurrent
    callers sharing one EventLog (HUNT_WAVE_WIDTH>1's ThreadPoolExecutor)
    can never retire a DIFFERENT thread's call_id — each call closes only
    the id it itself opened.

    The attempt really happened and really burned wall-clock, so this is a
    close event, not a suppression of the open one: hiding the abandoned
    attempt would erase evidence of a slow/dying tier from the cost/latency
    views, and would recreate the "went quiet, no evidence why" gap this
    telemetry exists to close. Every llm_call_start must end in exactly one
    of llm_call (served) or llm_call_aborted (raised) — never neither.

    A call that completes and merely returns an EMPTY result (no raise) is
    NOT this case — it genuinely ran, so it closes with a normal `llm_call`
    like any other successful attempt; only a raise should ever reach this
    function. `reason` is why it raised (e.g. "exception"); `tier` is which
    provider the raising attempt belonged to (e.g. "ollama", "primary")."""
    if event_log is None:
        return
    event_log.emit("llm_call_aborted",
                    host=getattr(event_log, "_current_host", None),
                    phase=getattr(event_log, "_current_phase", None),
                    agent_id=getattr(event_log, "_current_agent_id", None),
                    parent=getattr(event_log, "_current_parent_id", None),
                    detail={"call_id": call_id, "reason": reason, "tier": tier})


# Hands granted to tool-using agents (hunt/validate). Burp is the preferred
# request path (auditable); rag_search is ad-hoc retrieval; hackerone is intel.
DEFAULT_ALLOWED = ["Bash(curl:*)", "Bash(python3:*)", "Bash(jq:*)",
                   "Bash(tooling/browser-use/run.sh:*)",
                   "mcp__rag__rag_search", "mcp__memory__recall", "mcp__hackerone__*", "mcp__burp__*",
                   # SP3 authenticated hunt: replay/replay_race (justification-railed
                   # in the server) + chrome-devtools navigation. Shared list; the
                   # unauth/authed split is persona-scoped (see slice-4c plan).
                   # probe_many (slice 0): bounded read-only batch probe — checks many
                   # URLs in ONE call instead of one replay() per URL; scope/egress-gated
                   # same as replay().
                   "mcp__replay__replay", "mcp__replay__replay_race",
                   "mcp__replay__probe_many", "mcp__chrome__*",
                   # curated arsenal — permissive by design; the server's arg-rails +
                   # required justification + audit are the security boundary, not
                   # this list (the DeepSeek path ignores it entirely).
                   "mcp__arsenal__arsenal_nuclei", "mcp__arsenal__arsenal_dalfox",
                   "mcp__arsenal__arsenal_xsstrike", "mcp__arsenal__arsenal_byp4xx",
                   "mcp__arsenal__arsenal_jwt_tool",
                   "mcp__arsenal__arsenal_interactsh_client",
                   "mcp__arsenal__arsenal_response_differ",
                   "mcp__arsenal__arsenal_sspp_probe",
                   "mcp__arsenal__arsenal_cspt_finder",
                   "mcp__arsenal__arsenal_ffuf", "mcp__arsenal__arsenal_katana",
                   "mcp__arsenal__arsenal_arjun", "mcp__arsenal__arsenal_linkfinder",
                   "mcp__arsenal__arsenal_sqlmap", "mcp__arsenal__arsenal_msf_check",
                   "mcp__arsenal__arsenal_h1_idor_scanner",
                   "mcp__arsenal__arsenal_h1_oauth_tester",
                   "mcp__arsenal__arsenal_origin_ip_unmask",
                   # Group B — CVE-lookup MCP: fallback+enrichment only,
                   # never a substitute for the deterministic match_cves() path.
                   "mcp__cve__triage_cve", "mcp__cve__search_cves",
                   "mcp__cve__lookup_cve"]


class ClaudeCodeProvider:
    """Default provider — headless `claude -p`. Returns the agent's result text.

    With an `mcp_config`, the dispatched agent gets MCP hands (Burp proxy,
    rag_search, HackerOne) via `--mcp-config` + `--allowedTools`.
    """

    def __init__(self, mcp_config=None, allowed_tools: list[str] | None = None,
                 event_log=None):
        self.mcp_config = mcp_config
        self.allowed_tools = allowed_tools if allowed_tools is not None else DEFAULT_ALLOWED
        self.event_log = event_log

    def _emit_limit(self, marker: str) -> None:
        if self.event_log is not None:
            self.event_log.emit("limit_hit", detail={"marker": marker})

    def _emit_llm_call(self, model: str, obj: dict, call_id: str) -> None:
        if self.event_log is None:
            return
        usage = obj.get("usage") or {}
        self.event_log.emit("llm_call",
                            host=getattr(self.event_log, "_current_host", None),
                            phase=getattr(self.event_log, "_current_phase", None),
                            agent_id=getattr(self.event_log, "_current_agent_id", None),
                            parent=getattr(self.event_log, "_current_parent_id", None),
                            detail={"model": model,
                                    "call_id": call_id,
                                    "input_tokens": usage.get("input_tokens"),
                                    "output_tokens": usage.get("output_tokens"),
                                    "cost_usd": obj.get("total_cost_usd"),
                                    "num_turns": obj.get("num_turns")})

    def complete(self, prompt: str, *, model: str = "claude-sonnet-4-6",
                 max_turns: int = 40, timeout: int = 600, tools_on: bool = False,
                 thinking=None) -> str:   # claude has no thinking flag — ignored
        return self.complete_ex(prompt, model=model, max_turns=max_turns,
                                timeout=timeout, tools_on=tools_on,
                                thinking=thinking)[0]

    def complete_ex(self, prompt: str, *, model: str = "claude-sonnet-4-6",
                    max_turns: int = 40, timeout: int = 600, tools_on: bool = False,
                    thinking=None) -> tuple[str, int | None]:
        cmd = ["claude", "-p", prompt,
               "--permission-mode", "bypassPermissions",
               "--max-turns", str(max_turns), "--model", model,
               "--output-format", "json"]
        if self.mcp_config:
            cmd += ["--mcp-config", str(self.mcp_config), "--strict-mcp-config",
                    "--allowedTools", ",".join(self.allowed_tools)]
        if not tools_on:
            cmd.append("--disable-slash-commands")
        # The `claude` child is what actually spawns the python MCP servers
        # (agent/mcp/amaterasu-mcp.json); it can only pass along what its own
        # env carries, so whenever MCP hands are granted, export the import
        # root into the child's env rather than relying on inheritance from
        # whatever cwd Claude Code happened to launch this process from.
        env = ensure_import_root_env(os.environ) if self.mcp_config else None
        call_id = new_call_id()
        emit_llm_call_start(self.event_log, call_id)
        try:
            p = subprocess.run(cmd, capture_output=True, text=True,
                                encoding="utf-8", errors="replace", timeout=timeout,
                                env=env)
        except subprocess.TimeoutExpired:
            # The subprocess call itself failed to complete — a genuine
            # abandonment, not "the model answered with nothing". Close this
            # call_id now, from this call's own local variable: no shared
            # state read, so a concurrent caller sharing this provider/event
            # log (e.g. HybridProvider's haiku-delegate fallback under
            # HUNT_WAVE_WIDTH>1) can never retire a DIFFERENT call's id.
            emit_llm_call_aborted(self.event_log, call_id, reason="timeout",
                                 tier="claude_code")
            return "", None
        except OSError as exc:
            # A missing/unexecutable `claude` binary raises OSError
            # (FileNotFoundError is a subclass), not TimeoutExpired -- the
            # old except clause only caught the timeout case, so this
            # path left the call_id open and the entity read "◉ pensando"
            # until liveness's 1800s defense-in-depth ceiling.
            #
            # Close the call_id, then RE-RAISE (same shape as the sibling
            # deepseek `except Exception` above): swallowing it into
            # ("", None) would turn a misconfigured legacy run into empty
            # completions in every phase, indistinguishable from a model
            # that answered with nothing. Only the call_id leak was the bug;
            # the error itself must still reach the caller.
            emit_llm_call_aborted(self.event_log, call_id,
                                 reason=f"{type(exc).__name__}: {exc}",
                                 tier="claude_code")
            raise

        try:
            obj = json.loads(p.stdout)
        except Exception:
            # Non-JSON stdout (e.g. a bare session-limit notice) — treat usage/auth
            # limit notices as no-result so they never leak into a report or finding.
            marker = _matched_marker(p.stdout)
            if marker:
                self._emit_limit(marker)
                emit_llm_call_aborted(self.event_log, call_id, reason="limit",
                                     tier="claude_code")
                return "", None
            emit_llm_call_aborted(self.event_log, call_id, reason="non_json_output",
                                 tier="claude_code")
            return p.stdout[:500], None
        # claude -p signals failures (max-turns, exec error, usage limit) with
        # is_error. Returning the error text as a "result" would corrupt reports
        # and risk spurious findings, so collapse any error to empty.
        if obj.get("is_error") or str(obj.get("subtype", "")).startswith("error"):
            emit_llm_call_aborted(self.event_log, call_id, reason="is_error",
                                 tier="claude_code")
            return "", None
        result = obj.get("result") or ""
        marker = _matched_marker(result)
        if marker:
            self._emit_limit(marker)
            emit_llm_call_aborted(self.event_log, call_id, reason="limit",
                                 tier="claude_code")
            return "", None
        self._emit_llm_call(model, obj, call_id)
        return result, obj.get("num_turns")


class FakeProvider:
    """Test/--mock provider: returns canned responses, records prompts."""

    def __init__(self, responses: list[str] | None = None, num_turns=None):
        self._responses = list(responses or [])
        # Known turn count(s) complete_ex surfaces. An int (or None) is used for
        # every call; a list is consumed one entry per call (then falls back to
        # None) so a test can vary turns across a lap-chain.
        self._num_turns = num_turns
        self.calls: list[str] = []
        self.models: list[str] = []
        self.last_kwargs: dict = {}
        # Mirrors ClaudeCodeProvider/DeepSeekProvider: orchestrator.run() wires
        # provider.event_log = elog when the attribute exists and is None (see
        # orchestrator.py). Emitting an "llm_call" event per dispatch here keeps
        # --mock/test runs' telemetry shape consistent with real providers, so
        # things like triage_batch's parent-link (elog.last_llm_call_id()) are
        # exercisable under FakeProvider too.
        self.event_log = None

    def complete(self, prompt: str, *, model="", max_turns=0, timeout=0,
                 tools_on=False, thinking=None) -> str:
        self.calls.append(prompt)
        self.models.append(model)
        self.last_kwargs = {"model": model, "max_turns": max_turns, "timeout": timeout,
                            "tools_on": tools_on, "thinking": thinking}
        if self.event_log is not None:
            call_id = new_call_id()
            emit_llm_call_start(self.event_log, call_id)
            self.event_log.emit("llm_call",
                                host=getattr(self.event_log, "_current_host", None),
                                phase=getattr(self.event_log, "_current_phase", None),
                                agent_id=getattr(self.event_log, "_current_agent_id", None),
                                parent=getattr(self.event_log, "_current_parent_id", None),
                                detail={"model": model, "call_id": call_id})
        if self._responses:
            return self._responses.pop(0)
        return "```json\n{}\n```"

    def _next_turns(self):
        if isinstance(self._num_turns, list):
            return self._num_turns.pop(0) if self._num_turns else None
        return self._num_turns

    def complete_ex(self, prompt: str, *, model="", max_turns=0, timeout=0,
                    tools_on=False, thinking=None) -> tuple[str, int | None]:
        # Record the turn count BEFORE complete() (a list is consumed per call).
        turns = self._next_turns()
        text = self.complete(prompt, model=model, max_turns=max_turns,
                             timeout=timeout, tools_on=tools_on, thinking=thinking)
        return text, turns
