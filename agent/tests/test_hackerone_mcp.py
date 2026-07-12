"""Regression tests for the HackerOne MCP server.

Guards the two defects fixed 2026-06-30:
  1. server.py was a plain CLI (no MCP layer) -> bridge got a broken pipe.
  2. search_disclosed_reports hit a removed GraphQL field.
These tests are offline (no network): they exercise registration + the degraded
search path, not the live GraphQL calls.
"""
import importlib.util
from pathlib import Path

import pytest

_SERVER = (Path(__file__).resolve().parents[2]
           / "dependencies" / "mcp" / "hackerone-mcp" / "server.py")


def _load():
    spec = importlib.util.spec_from_file_location("h1_server", _SERVER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_registers_three_mcp_tools():
    mod = _load()
    assert sorted(mod.registered_tool_names()) == [
        "get_program_policy", "get_program_stats", "search_disclosed_reports",
    ]


def test_search_degrades_to_rag_offline():
    mod = _load()
    out = mod.search_disclosed_reports(keyword="ssrf", program="airbnb")
    assert out["unsupported"] is True
    assert out["use_instead"] == "mcp__rag__rag_search"
    assert out["query"]["keyword"] == "ssrf"


def test_stats_query_uses_current_schema_fields():
    """The dead fields that broke the live call must not reappear as GraphQL
    selections (matched as a field alone on an indented line — prose mentions in
    comments/docstrings are allowed)."""
    import re
    src = _SERVER.read_text()
    for dead in ("default_currency", "average_time_to_bounty_awarded",
                 "average_time_to_first_program_response", "hacktivity_items"):
        assert not re.search(rf"\n\s+{dead}[\s(]", src), \
            f"stale H1 schema field still used as a query selection: {dead}"
