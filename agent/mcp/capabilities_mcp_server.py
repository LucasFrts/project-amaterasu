"""MCP server exposing the capability registry (agent.capabilities) as two
tools: list_capabilities and invoke_capability. Thin JSON-in/JSON-out wrapper —
no new logic, same routing/safety as the underlying functions."""
from __future__ import annotations

from dataclasses import asdict

from mcp.server.fastmcp import FastMCP

from amaterasu.agent.capabilities import invoke_capability as _invoke_capability
from amaterasu.agent.capabilities import list_capabilities as _list_capabilities

mcp = FastMCP("amaterasu-capabilities")


@mcp.tool()
def list_capabilities(kind: str | None = None,
                      vuln_class: str | None = None) -> list[dict]:
    """List every capability amaterasu can invoke (arsenal tools, skills,
    hunt personas, and the full pipeline), optionally filtered by kind
    ("arsenal_tool" | "skill" | "persona" | "pipeline") and/or vuln_class."""
    return [asdict(c) for c in _list_capabilities(kind=kind, vuln_class=vuln_class)]


@mcp.tool()
def invoke_capability(cap_id: str, target: str, in_scope: list[str],
                      args: dict | None = None) -> dict:
    """Invoke a capability by id against a target, within the given in-scope
    hosts/patterns. `args` carries any capability-specific extras (e.g.
    `confirm` for arsenal tools requiring confirmation)."""
    return _invoke_capability(cap_id, target=target, in_scope=in_scope, args=args)


if __name__ == "__main__":
    mcp.run()
