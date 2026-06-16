"""Local sentence-transformers embedding wrapper (lazy-loaded)."""
from __future__ import annotations

from amaterasu.rag.config import EMBED_MODEL

try:  # imported lazily-friendly; real dep only needed at encode time
    from sentence_transformers import SentenceTransformer
except ImportError:  # pragma: no cover - exercised only without the dep installed
    SentenceTransformer = None  # type: ignore


class Embedder:
    """Wraps BAAI/bge-small-en-v1.5. Loads the model on first encode()."""

    def __init__(self, model_name: str = EMBED_MODEL):
        self._model_name = model_name
        self._model = None

    def _load(self):
        if self._model is None:
            if SentenceTransformer is None:  # pragma: no cover
                raise RuntimeError(
                    "sentence-transformers not installed; "
                    "pip install -r amaterasu/requirements.txt")
            self._model = SentenceTransformer(self._model_name)
        return self._model

    def encode(self, texts: list[str]) -> list[list[float]]:
        model = self._load()
        arr = model.encode(texts, normalize_embeddings=True, batch_size=64)
        return [list(map(float, row)) for row in arr]
