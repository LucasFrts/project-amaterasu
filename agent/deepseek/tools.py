"""Function-call tools for the DeepSeek agentic loop, each scope-gated."""
from __future__ import annotations

import json
import re
import subprocess
import time
from typing import Callable

from amaterasu.agent.config import (TOOL_OBS_CAP_BYTES, TOOL_OBS_HEAD,
                                     TOOL_OBS_TAIL)
from amaterasu.agent.scope_gate import ScopeGate, scope_audit


def cap_observation(text, *, cap_bytes: int = TOOL_OBS_CAP_BYTES,
                    head: int = TOOL_OBS_HEAD, tail: int = TOOL_OBS_TAIL) -> str:
    """Bound a tool observation before it enters the agent transcript. Short
    output passes through untouched; long output keeps `head` leading bytes
    (where an HTTP status line + headers sit) and `tail` trailing bytes, joined
    by a marker that reports the exact byte-count dropped and how to see more.
    Null-safe."""
    if not text:
        return ""
    if len(text) <= cap_bytes or head + tail >= len(text):
        return text
    cut = len(text) - head - tail
    return (text[:head]
            + f"\n…[{cut} bytes truncated — re-run piping through "
              "`head -c`/`grep`/`jq` to see the part you need]…\n"
            + text[-tail:])


# A bare hostname (has a dot + TLD) or a dotted IPv4 — catches `curl evil.com`
# and `nc 10.0.0.1` that carry no scheme and so escape scope_audit's URL regex.
_BARE_HOST_RE = re.compile(r"\b(?:(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}|(?:\d{1,3}\.){3}\d{1,3})\b")


def shell_scope_violations(command: str, gate) -> list[str]:
    """Fail-closed host check for a shell command. Returns the out-of-scope hosts
    it would touch — scheme'd URLs, Host: headers (via scope_audit) AND bare
    domains/IPs. Any out-of-scope host -> the command is denied before exec."""
    bad = list(scope_audit(command, gate))            # scheme'd + Host: header hosts
    for tok in _BARE_HOST_RE.findall(command or ""):
        host = tok.strip().lower()
        if host and not gate.allows("https://" + host) and host not in bad:
            bad.append(host)
    return bad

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
                 timeout: int = 180, event_log=None,
                 obs_cap_bytes: int = TOOL_OBS_CAP_BYTES,
                 obs_head: int = TOOL_OBS_HEAD, obs_tail: int = TOOL_OBS_TAIL):
        self._gate = gate
        self._mcp = mcp_bridge
        self._allowed = allowed  # reserved for a future per-tool allowlist; not yet enforced
        self._timeout = timeout
        self._shell_exec = shell_exec or self._default_shell
        self._event_log = event_log
        self._obs_cap_bytes = obs_cap_bytes
        self._obs_head = obs_head
        self._obs_tail = obs_tail

    def _default_shell(self, command: str) -> str:
        # shell=True + timeout SIGKILLs the shell but not grandchildren (Python limitation); callers must avoid forking commands.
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
        # Resilience: a single misbehaving tool (malformed URL in scope audit,
        # non-utf8 output, MCP hiccup) must never crash the whole hunt. Any
        # exception becomes an error string the model can react to. The scope
        # check runs INSIDE the try, before exec, so a crash there is fail-closed
        # (the command never runs).
        start = time.monotonic()
        # A weaker model sometimes mistypes a registered tool's fully-qualified
        # name by a small, predictable amount (collapsing a redundant
        # server/tool segment — see McpBridge.resolve docstring). Resolve
        # BEFORE dispatch so the call still runs against the tool the model
        # clearly meant, instead of burning a turn on "tool unavailable" —
        # only on an exact, unambiguous normalized match; never a guess.
        dispatch_name = name
        if self._mcp is not None and name != "shell" and not self._mcp.has(name):
            fix = self._mcp.resolve(name)
            if fix:
                dispatch_name = fix
        try:
            result = self._execute(dispatch_name, args)
        except Exception as e:  # noqa: BLE001 — deliberate catch-all resilience layer
            result = f"ERROR: tool '{dispatch_name}' failed: {type(e).__name__}: {e}"
        # Cap the observation handed back to the model so one big dump can't
        # balloon the transcript every turn. Telemetry keeps the ORIGINAL length
        # so truncation stays visible in cost_report.
        capped = cap_observation(result, cap_bytes=self._obs_cap_bytes,
                                 head=self._obs_head, tail=self._obs_tail)
        if self._event_log is not None:
            detail = {"tool": name,
                      "ok": not result.startswith("ERROR:"),
                      "duration_ms": int((time.monotonic() - start) * 1000),
                      "result_len": len(result),
                      "truncated": len(capped) < len(result),
                      "args_summary": str(args)[:120]}
            if dispatch_name != name:
                detail["corrected_to"] = dispatch_name
            self._event_log.emit("tool_call",
                                 host=getattr(self._event_log, "_current_host", None),
                                 phase=getattr(self._event_log, "_current_phase", None),
                                 detail=detail)
        return capped

    def _execute(self, name: str, args: dict) -> str:
        if name == "shell":
            command = str(args.get("command", ""))
            bad = shell_scope_violations(command, self._gate)
            if bad:
                return "DENIED: out-of-scope host(s): " + ", ".join(bad)
            return self._shell_exec(command)
        if self._mcp is not None and self._mcp.has(name):
            denial = self._deny(json.dumps(args))
            if denial:
                return denial
            return self._mcp.call(name, args)
        return f"ERROR: tool '{name}' is unavailable"
