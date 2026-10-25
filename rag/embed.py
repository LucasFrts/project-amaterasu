"""Local sentence-transformers embedding wrapper (lazy-loaded)."""
from __future__ import annotations

from amaterasu.rag.config import EMBED_MODEL

# Deliberately NOT imported at module scope. `import sentence_transformers`
# pulls in torch: measured 727 MB maxrss for `import amaterasu.rag.embed`
# against 70 MB without it. Nothing needs the class until a real encode(), but
# the test suite's autouse guard (root `conftest.py`) imports THIS module in
# every test to swap the class out -- so a module-scope import multiplied that
# 700 MB by every xdist worker in every concurrently-running suite, which is
# what OOM-killed this box three times on 2026-10-24 (several ship workflows,
# each with several implementer agents, each running the suite). Resolving it
# inside `_load()` keeps a worker at ~70 MB.
#
# The name stays a module global so `monkeypatch.setattr(embed_mod,
# "SentenceTransformer", Fake)` (the conftest guard, and every rag/memory test)
# still intercepts: a non-None value here is used as-is and no heavy import
# happens at all.
SentenceTransformer = None  # type: ignore


def _resolve_sentence_transformer():
    """Import the real class on demand, caching it in the module global."""
    global SentenceTransformer
    if SentenceTransformer is None:
        try:
            from sentence_transformers import SentenceTransformer as _ST
        except ImportError:  # pragma: no cover - only without the dep installed
            return None
        SentenceTransformer = _ST  # type: ignore
    return SentenceTransformer


class Embedder:
    """Wraps BAAI/bge-small-en-v1.5. Loads the model on first encode()."""

    def __init__(self, model_name: str = EMBED_MODEL):
        self._model_name = model_name
        self._model = None

    def _load(self):
        if self._model is None:
            cls = _resolve_sentence_transformer()
            if cls is None:  # pragma: no cover
                raise RuntimeError(
                    "sentence-transformers not installed; "
                    "pip install -r amaterasu/requirements.txt")
            self._model = cls(self._model_name)
        return self._model

    def encode(self, texts: list[str]) -> list[list[float]]:
        model = self._load()
        arr = model.encode(texts, normalize_embeddings=True, batch_size=64)
        return [list(map(float, row)) for row in arr]
