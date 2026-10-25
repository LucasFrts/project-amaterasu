"""MCP server exposing the capability registry (agent.capabilities) as two
tools: list_capabilities and invoke_capability. Thin JSON-in/JSON-out wrapper —
no new logic, same routing/safety as the underlying functions.

SAFETY NOTE (final-review, 2026-08-29; reaffirmed Task 11, whole-branch
review, 2026-10-24): this server exposes the FULL 42-tool arsenal.tools.yaml
registry via invoke_capability's arsenal_tool branch — every tool, `confirm`
taken straight from caller-supplied args. This is UNLIKE arsenal_mcp_server.py,
which deliberately curates only 14 tools behind an arg policy, a REQUIRED
justification for aggressive tools, an audit record, and `_confirm_allowed()`
(honoring AMATERASU_ARSENAL_SAFE_MODE). This server is intended for
operator-facing/interactive use — a human reviewing what to invoke — NOT for
the autonomous hunt-persona loop, and NOT for an interactive Claude Code
session either: it is currently unreachable from the hunt-persona loop only
because "capabilities" (mcp__capabilities__*) is not in agent/provider.py's
DEFAULT_ALLOWED, and it must NOT be added there without first building rails
equivalent to arsenal_mcp_server.py's (AMATERASU_SCOPE_FILE instead of the
caller's in_scope, cap_id restricted to the EXPOSED set, the pipeline/persona
branches dropped, confirm routed through _confirm_allowed()).

NO TRACKED MCP REGISTRY may carry a `capabilities` entry — `.mcp.json` and
`agent/mcp/amaterasu-mcp.json` would hand this straight to an interactive
model with no DEFAULT_ALLOWED-equivalent gate on that path at all. This
module stays on disk for deliberate operator use only, invoked through an
explicit, untracked, operator-owned registry passed with
`claude --mcp-config <path>`.
`agent/tests/test_capabilities_not_in_tracked_registries.py` pins this
invariant across every tracked registry in the repo, by content not by a
hardcoded pair of paths."""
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
