"""MCP server exposing two-tier recall to the hunt agent (pull-not-push). Read-only:
recall never mutates a store and never sends traffic. Stores are located from the
SAME env the orchestrator sets (AMATERASU_APEX_DIR) plus AMATERASU_RUN_ID. Missing
env → no stores → recall returns [] (fail-safe, spec §6)."""
from __future__ import annotations

import os
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from amaterasu.agent.config import (RECALL_K, RUN_MEMORY_COLLECTION,
                                    RUN_MEMORY_DIRNAME, TARGET_MEMORY_COLLECTION,
                                    TARGET_MEMORY_DIRNAME)
from amaterasu.agent.memory.recall import recall as _recall
from amaterasu.agent.memory.store import MemoryStore

mcp = FastMCP("amaterasu-memory")


def _stores():
    apex = os.environ.get("AMATERASU_APEX_DIR")
    run_id = os.environ.get("AMATERASU_RUN_ID")
    if not apex or not run_id:
        return None, None
    apex_dir = Path(apex)
    run_store = MemoryStore(
        apex_dir / run_id / RUN_MEMORY_DIRNAME / "chroma", RUN_MEMORY_COLLECTION)
    target_store = MemoryStore(
        apex_dir / TARGET_MEMORY_DIRNAME / "chroma", TARGET_MEMORY_COLLECTION)
    return run_store, target_store


@mcp.tool()
def recall(query: str, k: int = RECALL_K) -> list[dict]:
    """Semantic recall over RunMemory + TargetMemory for the current run/target.
    Returns compact nearest-first rows; a `stale` flag marks a durable hit whose
    app fingerprint has moved on. Empty list when memory is absent."""
    run_store, target_store = _stores()
    # Slice-2: thread current_app_fingerprint from the live fingerprint so target-tier staleness activates.
    return _recall(query, run_store=run_store, target_store=target_store, k=k)


if __name__ == "__main__":
    mcp.run()
