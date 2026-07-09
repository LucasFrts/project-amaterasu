"""Live-path factory: build the run-scoped RunMemory store + writer for the
orchestrator. Fail-safe — a missing embedder / chroma / bad path yields
(None, None) so the hunt runs exactly as before (spec §6)."""
from __future__ import annotations

from pathlib import Path

from amaterasu.agent.config import RUN_MEMORY_COLLECTION, RUN_MEMORY_DIRNAME
from amaterasu.agent.memory.store import MemoryStore
from amaterasu.agent.memory.writer import MemoryWriter


def build_run_memory(apex_dir, run_id: str):
    """(MemoryStore, MemoryWriter) for <apex_dir>/<run_id>/run-memory/chroma,
    or (None, None) on any error."""
    try:
        path = Path(apex_dir) / run_id / RUN_MEMORY_DIRNAME / "chroma"
        store = MemoryStore(path, RUN_MEMORY_COLLECTION)
        return store, MemoryWriter(store)
    except Exception as exc:   # spec §6 — memory is never load-bearing
        print(f"memory live: build failed ({exc}) — hunt continues without memory")
        return None, None
