"""Pluggable LLM provider — decouples the orchestrator from claude -p."""
from __future__ import annotations

import json
import subprocess
from typing import Protocol


class LLMProvider(Protocol):
    def complete(self, prompt: str, *, model: str, max_turns: int,
                 timeout: int, tools_on: bool) -> str: ...


# Hands granted to tool-using agents (hunt/validate). Burp is the preferred
# request path (auditable); rag_search is ad-hoc retrieval; hackerone is intel.
DEFAULT_ALLOWED = ["Bash(curl:*)", "Bash(python3:*)", "Bash(jq:*)",
                   "Bash(tooling/browser-use/run.sh:*)",
                   "mcp__rag__rag_search", "mcp__hackerone__*", "mcp__burp__*"]


class ClaudeCodeProvider:
    """Default provider — headless `claude -p`. Returns the agent's result text.

    With an `mcp_config`, the dispatched agent gets MCP hands (Burp proxy,
    rag_search, HackerOne) via `--mcp-config` + `--allowedTools`.
    """

    def __init__(self, mcp_config=None, allowed_tools: list[str] | None = None):
        self.mcp_config = mcp_config
        self.allowed_tools = allowed_tools if allowed_tools is not None else DEFAULT_ALLOWED

    def complete(self, prompt: str, *, model: str = "claude-sonnet-4-6",
                 max_turns: int = 40, timeout: int = 600, tools_on: bool = False) -> str:
        cmd = ["claude", "-p", prompt,
               "--permission-mode", "bypassPermissions",
               "--max-turns", str(max_turns), "--model", model,
               "--output-format", "json"]
        if self.mcp_config:
            cmd += ["--mcp-config", str(self.mcp_config), "--strict-mcp-config",
                    "--allowedTools", ",".join(self.allowed_tools)]
        if not tools_on:
            cmd.append("--disable-slash-commands")
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return ""
        try:
            return json.loads(p.stdout).get("result") or ""
        except Exception:
            return p.stdout[:500]


class FakeProvider:
    """Test/--mock provider: returns canned responses, records prompts."""

    def __init__(self, responses: list[str] | None = None):
        self._responses = list(responses or [])
        self.calls: list[str] = []

    def complete(self, prompt: str, *, model="", max_turns=0, timeout=0, tools_on=False) -> str:
        self.calls.append(prompt)
        if self._responses:
            return self._responses.pop(0)
        return "```json\n{}\n```"
