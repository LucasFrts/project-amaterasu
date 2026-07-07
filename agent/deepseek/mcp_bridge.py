"""Bridge MCP stdio servers to DeepSeek function-calls. SSE/unresolved-env
servers are skipped (logged), never fatal — a missing BURP_MCP_JAR must not
break a run."""
from __future__ import annotations

import json
import logging
import os
import re
import select
import subprocess
import time
from typing import Callable

from amaterasu.agent.config import MCP_CALL_TIMEOUT

_log = logging.getLogger(__name__)

_UNRESOLVED = re.compile(r"\$\{[^}]+\}")


def _resolve(token: str, env: dict) -> str | None:
    """Substitute ${VAR} / ${VAR:-default}. Return None if any var is unresolved."""
    has_unresolved = False

    def sub(m):
        nonlocal has_unresolved
        body = m.group(0)[2:-1]
        name, has_default_sep, default = body.partition(":-")
        if name in env:
            return env[name]
        if has_default_sep:          # ${VAR:-fallback} — use the fallback
            return default
        has_unresolved = True        # ${VAR} with no env entry and no default
        return m.group(0)            # keep original so caller can see it

    out = _UNRESOLVED.sub(sub, token)
    return None if has_unresolved else out


class McpStdioSession:
    """Newline-delimited JSON-RPC over a spawned process' stdio."""
    def __init__(self, argv: list[str], *, timeout: float = MCP_CALL_TIMEOUT):
        self._proc = subprocess.Popen(argv, stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, text=True, bufsize=1)
        self._id = 0
        self._timeout = timeout
        self._rpc("initialize", {"protocolVersion": "2024-11-05",
                                 "capabilities": {}, "clientInfo":
                                 {"name": "amaterasu", "version": "1"}})
        self._notify("notifications/initialized", {})

    def _rpc(self, method: str, params: dict) -> dict:
        self._id += 1
        msg = {"jsonrpc": "2.0", "id": self._id, "method": method, "params": params}
        self._proc.stdin.write(json.dumps(msg) + "\n")
        self._proc.stdin.flush()
        deadline = time.monotonic() + self._timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"MCP rpc '{method}' timed out after {self._timeout}s")
            ready, _, _ = select.select([self._proc.stdout], [], [], remaining)
            if not ready:
                continue                       # loop re-checks remaining -> raises at deadline
            line = self._proc.stdout.readline()
            if not line:
                return {}
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if obj.get("id") == self._id:
                return obj.get("result", {})

    def _notify(self, method: str, params: dict) -> None:
        msg = {"jsonrpc": "2.0", "method": method, "params": params}
        self._proc.stdin.write(json.dumps(msg) + "\n")
        self._proc.stdin.flush()

    def close(self) -> None:
        """Terminate the subprocess and wait for it to exit."""
        try:
            self._proc.terminate()
            self._proc.wait(timeout=5)
        except Exception:
            pass

    def list_tools(self) -> list[dict]:
        return self._rpc("tools/list", {}).get("tools", [])

    def call_tool(self, tool: str, args: dict) -> str:
        res = self._rpc("tools/call", {"name": tool, "arguments": args})
        parts = [c.get("text", "") for c in res.get("content", [])
                 if c.get("type") == "text"]
        return "\n".join(parts) if parts else json.dumps(res)


class McpBridge:
    def __init__(self, registry: dict, *, env: dict | None = None,
                 spawn: Callable[[list[str]], object] | None = None):
        self._env = env if env is not None else dict(os.environ)
        self._spawn = spawn or McpStdioSession
        self._sessions: dict[str, object] = {}       # server -> session
        self._index: dict[str, tuple[str, str]] = {}  # fq name -> (server, tool)
        self._schemas: list[dict] = []
        self._build(registry.get("mcpServers", {}))

    def _build(self, servers: dict) -> None:
        for name, cfg in servers.items():
            argv = [cfg.get("command", "")] + list(cfg.get("args", []))
            resolved = [_resolve(t, self._env) for t in argv]
            if any(r is None for r in resolved) or not resolved[0]:
                _log.warning(f"mcp_bridge: skipping '{name}' (unresolved env/command)")
                continue
            try:
                session = self._spawn(resolved)
                tools = session.list_tools()
            except Exception as exc:                  # spawn/list failed -> skip
                _log.warning(f"mcp_bridge: skipping '{name}' ({exc})")
                continue
            self._sessions[name] = session
            for t in tools:
                fq = f"mcp__{name}__{t['name']}"
                self._index[fq] = (name, t["name"])
                self._schemas.append({
                    "type": "function",
                    "function": {
                        "name": fq,
                        "description": t.get("description", ""),
                        "parameters": t.get("inputSchema",
                                            {"type": "object", "properties": {}}),
                    },
                })

    def close(self) -> None:
        """Close all active sessions and clear the sessions dict."""
        for session in self._sessions.values():
            if getattr(session, "close", None) is not None:
                session.close()
        self._sessions.clear()

    def schemas(self) -> list[dict]:
        return list(self._schemas)

    def has(self, name: str) -> bool:
        return name in self._index

    def call(self, name: str, args: dict) -> str:
        if name not in self._index:
            return f"ERROR: unknown MCP tool '{name}'"
        server, tool = self._index[name]
        try:
            return self._sessions[server].call_tool(tool, args)
        except Exception as exc:
            return f"ERROR: MCP call failed ({exc})"
