"""A Chroma collection of MemoryRecords. Mirrors rag/store.py but the unit is a
MemoryRecord, and the id is the record fingerprint so re-ingestion upserts in
place. Fail-safe: any store/embed error degrades to empty (spec §6)."""
from __future__ import annotations

from pathlib import Path

from amaterasu.agent.memory.record import MemoryRecord
from amaterasu.rag.config import QUERY_PREFIX


class MemoryStore:
    def __init__(self, path, name: str, *, embedder=None, client=None):
        self.path = Path(path)
        self.name = name if len(name) >= 3 else name + "_col"
        self._embedder = embedder
        self._client = client
        self._col = None

    def _embed(self, texts: list[str]) -> list[list[float]]:
        if self._embedder is None:
            from amaterasu.rag.embed import Embedder
            self._embedder = Embedder()
        return self._embedder.encode(texts)

    def _collection(self):
        if self._col is None:
            if self._client is None:
                import chromadb
                self._client = chromadb.PersistentClient(path=str(self.path))
            self._col = self._client.get_or_create_collection(
                self.name, metadata={"hnsw:space": "cosine"})
        return self._col

    def add(self, records: list[MemoryRecord]) -> None:
        if not records:
            return
        # Dedup within-batch by fingerprint: chromadb.upsert rejects a batch that
        # repeats the same id (even though it tolerates ids already in the
        # collection), which would drop the WHOLE batch. Same fingerprint == same
        # host|class|claim, so collapse to one record (last wins).
        records = list({r.fingerprint(): r for r in records}.values())
        try:
            vectors = self._embed([r.text for r in records])
            self._collection().upsert(
                ids=[r.fingerprint() for r in records],
                embeddings=vectors,
                documents=[r.text for r in records],
                metadatas=[r.to_metadata() for r in records],
            )
        except Exception as exc:   # spec §6: never raise into a caller
            print(f"memory store: add failed ({exc}) — skipped")

    def search(self, query: str, k: int) -> list[dict]:
        try:
            vec = self._embed([QUERY_PREFIX + query])[0]
            res = self._collection().query(
                query_embeddings=[vec], n_results=k,
                include=["documents", "metadatas", "distances"])
            ids = res.get("ids", [[]])[0]
            return [MemoryRecord.from_hit(res["documents"][0][i],
                                          res["metadatas"][0][i],
                                          res["distances"][0][i])
                    for i in range(len(ids))]
        except Exception as exc:
            print(f"memory store: search failed ({exc}) — empty")
            return []

    def count(self) -> int:
        try:
            return self._collection().count()
        except Exception:
            return 0
