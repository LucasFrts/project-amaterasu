import os
from pathlib import Path

from amaterasu.agent.memory.live import build_run_memory


def test_build_run_memory_returns_store_and_writer(tmp_path):
    store, writer = build_run_memory(tmp_path, "run-0003")
    assert store is not None and writer is not None
    # store path is the run-scoped run-memory chroma dir
    assert Path(store.path) == tmp_path / "run-0003" / "run-memory" / "chroma"
    # writer wraps that store
    assert writer.store is store


def test_build_run_memory_failsafe(monkeypatch, tmp_path):
    # Force MemoryStore construction to blow up → (None, None), never raise.
    import amaterasu.agent.memory.live as live

    def boom(*a, **k):
        raise RuntimeError("no chroma")
    monkeypatch.setattr(live, "MemoryStore", boom)
    assert build_run_memory(tmp_path, "run-0003") == (None, None)
