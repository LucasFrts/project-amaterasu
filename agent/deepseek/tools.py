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
        self._allowed = allowed  # reserved for a future per-tool allowlist; not yet enforced
        self._timeout = timeout
        self._shell_exec = shell_exec or self._default_shell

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
