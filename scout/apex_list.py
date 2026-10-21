"""Candidate apex listing for a HackerOne program.

Reads `get_program_policy`'s live `scopes` list (see
`dependencies/mcp/hackerone-mcp/server.py`) rather than `scope_checker.py` —
the latter stays the scope *gate* once an apex is chosen, it does not itself
enumerate a program's in-scope assets.
"""
from __future__ import annotations

from amaterasu.scout.h1_client import HackerOneClient


def list_apexes(program: str, *, client: HackerOneClient) -> list[dict]:
    policy = client.get_program_policy(program)
    scopes = policy.get("scopes", [])
    return [
        {
            "identifier": s.get("identifier"),
            "asset_type": s.get("type"),
            "bounty_eligible": s.get("bounty_eligible"),
        }
        for s in scopes
    ]
