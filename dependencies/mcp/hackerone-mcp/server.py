#!/usr/bin/env python3
"""
HackerOne MCP Server — public endpoints only (no auth required).

Provides three tools:
  - get_program_policy: policy text + structured scopes (excluded classes) [WORKS]
  - get_program_stats: bounty ranges, response times, resolved counts [WORKS]
  - search_disclosed_reports: prior-art search [DEGRADED — see note]

Lightweight wrapper around HackerOne's public GraphQL API. Authenticated
endpoints (submit_report, private scope) are deferred.

NOTE (2026-06-30): HackerOne removed the public `hacktivity_items` GraphQL query,
so `search_disclosed_reports` can no longer list disclosed reports without auth.
It now returns a structured notice pointing at the local `rag_search` MCP tool,
which already indexes 619 writeups + 713 CVEs for prior-art retrieval offline.

Run modes:
    python3 server.py                      # MCP stdio server (registry default)
    python3 server.py policy  <handle>     # standalone CLI test
    python3 server.py stats   <handle>
    python3 server.py search  <keyword> [--program <handle>] [--limit N]
"""

import json
import ssl
import sys
import urllib.request
import urllib.error
import urllib.parse
from datetime import datetime, timezone


# ─── SSL context ─────────────────────────────────────────────────────────────
_SSL_CTX = ssl.create_default_context()
try:
    import certifi
    _SSL_CTX = ssl.create_default_context(cafile=certifi.where())
except ImportError:
    _SSL_CTX.check_hostname = False
    _SSL_CTX.verify_mode = ssl.CERT_NONE

H1_GRAPHQL = "https://hackerone.com/graphql"
DEFAULT_TIMEOUT = 15


class HackerOneAPIError(Exception):
    """Raised on API failures (rate limit, timeout, bad response)."""
    def __init__(self, message, status_code=None):
        super().__init__(message)
        self.status_code = status_code


def _graphql_request(query: str, timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Execute a GraphQL request against HackerOne's public API."""
    payload = json.dumps({"query": query}).encode("utf-8")
    req = urllib.request.Request(
        H1_GRAPHQL,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "claude-bug-bounty/2.1",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_SSL_CTX) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            data = json.loads(body)
            if "errors" in data:
                raise HackerOneAPIError(
                    f"GraphQL errors: {data['errors']}",
                    status_code=200,
                )
            return data
    except urllib.error.HTTPError as e:
        raise HackerOneAPIError(
            f"HTTP {e.code}: {e.reason}",
            status_code=e.code,
        )
    except urllib.error.URLError as e:
        raise HackerOneAPIError(f"Network error: {e.reason}")
    except json.JSONDecodeError as e:
        raise HackerOneAPIError(f"Invalid JSON response: {e}")


# ─── Tool: search_disclosed_reports ──────────────────────────────────────────

def search_disclosed_reports(
    keyword: str = "",
    program: str = "",
    limit: int = 10,
) -> dict:
    """Search for disclosed prior-art reports.

    DEGRADED: HackerOne removed the public `hacktivity_items` GraphQL query
    (auth now required), so this no longer reaches H1. It returns a structured
    notice steering the caller to the local `rag_search` MCP tool, which indexes
    619 writeups + 713 CVEs for offline prior-art retrieval.

    Args:
        keyword: Search term (vuln type, tech, etc.)
        program: HackerOne program handle (e.g. "shopify")
        limit: Max results (kept for signature stability)

    Returns:
        Dict with `unsupported` flag + a `use_instead` pointer and an echo of args.
    """
    return {
        "unsupported": True,
        "reason": ("HackerOne's public hacktivity search (hacktivity_items) was "
                   "removed; disclosed-report listing now requires auth."),
        "use_instead": "mcp__rag__rag_search",
        "hint": (f"Call rag_search(query='{keyword or program} disclosed report', "
                 "k=8) for offline prior-art (writeups + CVEs)."),
        "query": {"keyword": keyword, "program": program, "limit": limit},
    }


# ─── Tool: get_program_stats ────────────────────────────────────────────────

def get_program_stats(program: str) -> dict:
    """Get public statistics for a HackerOne program.

    Args:
        program: HackerOne program handle (e.g. "shopify")

    Returns:
        Dict with bounty info, response times, resolved counts.
    """
    safe_program = program.replace('"', '\\"')
    # Field names follow the current H1 GraphQL `Team` schema (verified
    # 2026-06-30 via introspection): default_currency/average_time_to_* were
    # renamed/removed; use currency, average_bounty_*_amount, first_response_time.
    query = f"""{{
      team(handle: "{safe_program}") {{
        name
        handle
        url
        offers_bounties
        currency
        base_bounty
        resolved_report_count
        average_bounty_lower_amount
        average_bounty_upper_amount
        first_response_time
        resolution_time
        launched_at
        state
      }}
    }}"""

    data = _graphql_request(query)
    team = (data.get("data") or {}).get("team")
    if not team:
        return {"error": f"Program '{program}' not found", "program": program}

    return {
        "program": team.get("handle", ""),
        "name": team.get("name", ""),
        "url": team.get("url", ""),
        "offers_bounties": team.get("offers_bounties", False),
        "currency": team.get("currency", "USD"),
        "base_bounty": team.get("base_bounty"),
        "resolved_reports": team.get("resolved_report_count"),
        "avg_bounty_lower": team.get("average_bounty_lower_amount"),
        "avg_bounty_upper": team.get("average_bounty_upper_amount"),
        "first_response_time": team.get("first_response_time"),
        "resolution_time": team.get("resolution_time"),
        "launched_at": (team.get("launched_at") or "")[:10],
        "state": team.get("state", ""),
    }


# ─── Tool: get_program_policy ────────────────────────────────────────────────

def get_program_policy(program: str) -> dict:
    """Get the public policy for a HackerOne program.

    Args:
        program: HackerOne program handle (e.g. "shopify")

    Returns:
        Dict with safe harbor status, response SLAs, excluded vuln classes.
    """
    safe_program = program.replace('"', '\\"')
    query = f"""{{
      team(handle: "{safe_program}") {{
        name
        handle
        policy
        offers_bounties
        structured_scopes(first: 50, archived: false) {{
          nodes {{
            asset_type
            asset_identifier
            eligible_for_bounty
            eligible_for_submission
            instruction
          }}
        }}
      }}
    }}"""

    data = _graphql_request(query)
    team = (data.get("data") or {}).get("team")
    if not team:
        return {"error": f"Program '{program}' not found", "program": program}

    scopes = []
    scope_nodes = (team.get("structured_scopes") or {}).get("nodes", [])
    for s in scope_nodes:
        scopes.append({
            "type": s.get("asset_type", ""),
            "identifier": s.get("asset_identifier", ""),
            "bounty_eligible": s.get("eligible_for_bounty", False),
            "submission_eligible": s.get("eligible_for_submission", True),
            "instruction": s.get("instruction", ""),
        })

    return {
        "program": team.get("handle", ""),
        "name": team.get("name", ""),
        "offers_bounties": team.get("offers_bounties", False),
        "policy_text": team.get("policy", ""),
        "scopes": scopes,
    }


# ─── MCP server (stdio) ──────────────────────────────────────────────────────
# Registered lazily so importing this module (CLI use, tests) does not require the
# `mcp` package. serve_mcp() builds a FastMCP app exposing the 3 functions above.

def build_mcp():
    """Construct the FastMCP app with the three tools registered."""
    from mcp.server.fastmcp import FastMCP

    mcp = FastMCP("amaterasu-hackerone")
    mcp.tool()(get_program_policy)
    mcp.tool()(get_program_stats)
    mcp.tool()(search_disclosed_reports)
    return mcp


def registered_tool_names(mcp=None) -> list[str]:
    """Names of registered MCP tools (used by tests; FastMCP API may vary)."""
    import asyncio
    mcp = mcp or build_mcp()
    return [t.name for t in asyncio.run(mcp.list_tools())]


def serve_mcp() -> None:
    """Run the MCP stdio server (default when invoked with no CLI subcommand)."""
    build_mcp().run()


# ─── CLI interface ───────────────────────────────────────────────────────────

def main():
    # No subcommand -> act as the MCP stdio server (how the registry launches us).
    if len(sys.argv) < 2:
        serve_mcp()
        return

    cmd = sys.argv[1]

    try:
        if cmd == "search":
            keyword = sys.argv[2] if len(sys.argv) > 2 else ""
            program = ""
            limit = 10
            i = 3
            while i < len(sys.argv):
                if sys.argv[i] == "--program" and i + 1 < len(sys.argv):
                    program = sys.argv[i + 1]
                    i += 2
                elif sys.argv[i] == "--limit" and i + 1 < len(sys.argv):
                    limit = int(sys.argv[i + 1])
                    i += 2
                else:
                    i += 1
            results = search_disclosed_reports(keyword=keyword, program=program, limit=limit)
            print(json.dumps(results, indent=2))

        elif cmd == "stats":
            program = sys.argv[2] if len(sys.argv) > 2 else ""
            if not program:
                print("Error: program handle required")
                sys.exit(1)
            result = get_program_stats(program)
            print(json.dumps(result, indent=2))

        elif cmd == "policy":
            program = sys.argv[2] if len(sys.argv) > 2 else ""
            if not program:
                print("Error: program handle required")
                sys.exit(1)
            result = get_program_policy(program)
            print(json.dumps(result, indent=2))

        else:
            print(f"Unknown command: {cmd}")
            sys.exit(1)

    except HackerOneAPIError as e:
        print(json.dumps({"error": str(e), "status_code": e.status_code}))
        sys.exit(1)


if __name__ == "__main__":
    main()
