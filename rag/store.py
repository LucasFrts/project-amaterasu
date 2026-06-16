"""ChromaDB-backed vector store with impact-aware metadata."""
from __future__ import annotations

from pathlib import Path

import chromadb

from amaterasu.rag.chunk import Chunk
from amaterasu.rag.config import CHROMA_DIR, COLLECTION


def chunk_metadata(c: Chunk) -> dict:
    """Chroma-safe metadata: scalars only, no None, plus per-class boolean keys."""
    meta: dict = {
        "source": c.source,
        "doc_id": c.doc_id,
        "title": c.title,
        "url": c.url,
        "heading": c.heading or "",
        "chunk_idx": c.chunk_idx,
        "impact_tier": c.impact_tier,
        "vuln_class": ",".join(c.vuln_class),
    }
    if c.severity:
        meta["severity"] = c.severity
    if c.cvss is not None:
        meta["cvss"] = float(c.cvss)
    if c.year is not None:
        meta["year"] = int(c.year)
    for cls in c.vuln_class:
        meta[f"vc_{cls.replace('-', '_')}"] = True
    return meta


class Store:
    def __init__(self, path: Path | str = CHROMA_DIR, name: str = COLLECTION):
        self.client = chromadb.PersistentClient(path=str(path))
        self.name = name
        # ChromaDB >= 1.5 requires names of at least 3 characters.
        self._chroma_name = name if len(name) >= 3 else name + "_col"
        self.col = self.client.get_or_create_collection(
            self._chroma_name, metadata={"hnsw:space": "cosine"})

    def upsert(self, chunks: list[Chunk], vectors: list[list[float]]) -> None:
        if not chunks:
            return
        self.col.upsert(
            ids=[c.id for c in chunks],
            embeddings=vectors,
            documents=[c.text for c in chunks],
            metadatas=[chunk_metadata(c) for c in chunks],
        )

    def query(self, vector: list[float], where: dict | None, k: int) -> list[dict]:
        res = self.col.query(
            query_embeddings=[vector],
            where=where or None,
            n_results=k,
            include=["documents", "metadatas", "distances"],
        )
        out: list[dict] = []
        ids = res.get("ids", [[]])[0]
        for i in range(len(ids)):
            out.append({
                "document": res["documents"][0][i],
                "meta": res["metadatas"][0][i],
                "distance": res["distances"][0][i],
            })
        return out

    def reset(self) -> None:
        """Drop and recreate the collection (used by `build reindex`)."""
        self.client.delete_collection(self._chroma_name)
        self.col = self.client.get_or_create_collection(
            self._chroma_name, metadata={"hnsw:space": "cosine"})

    def stats(self) -> dict:
        return {"chunks": self.col.count()}
