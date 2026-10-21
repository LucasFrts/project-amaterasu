"""HackerOne client adapter.

Wraps the existing `dependencies/mcp/hackerone-mcp/server.py` module behind a
small `HackerOneClient` Protocol so Scout's ranking/listing code never imports
the MCP server module directly (tests get a `Fake*` instead, no network, no
`mcp` package import required).
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Protocol


class HackerOneClient(Protocol):
    def get_program_stats(self, handle: str) -> dict: ...
    def get_program_policy(self, handle: str) -> dict: ...


class RealHackerOneClient:
    """Loads and delegates to the live hackerone-mcp server module.

    Loaded by file path (mirrors `agent/tests/test_hackerone_mcp.py`'s
    `_load()`) rather than imported as `amaterasu.dependencies...` so this
    stays correct however the MCP server package is laid out.
    """

    def __init__(self, server_path: Path | None = None):
        if server_path is None:
            server_path = (
                Path(__file__).resolve().parents[1]
                / "dependencies" / "mcp" / "hackerone-mcp" / "server.py"
            )
        spec = importlib.util.spec_from_file_location("h1_server", server_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self._mod = mod

    def get_program_stats(self, handle: str) -> dict:
        return self._mod.get_program_stats(handle)

    def get_program_policy(self, handle: str) -> dict:
        return self._mod.get_program_policy(handle)
