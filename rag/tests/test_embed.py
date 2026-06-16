import numpy as np

from amaterasu.rag import embed as embed_mod
from amaterasu.rag.embed import Embedder


class _FakeST:
    """Stand-in for SentenceTransformer: returns deterministic unit vectors."""
    def __init__(self, name):
        self.name = name

    def encode(self, texts, normalize_embeddings=True, batch_size=64):
        arr = np.array([[float(len(t)), 1.0, 2.0] for t in texts], dtype="float32")
        if normalize_embeddings:
            arr = arr / np.linalg.norm(arr, axis=1, keepdims=True)
        return arr


def test_encode_returns_list_of_vectors(monkeypatch):
    monkeypatch.setattr(embed_mod, "SentenceTransformer", _FakeST)
    e = Embedder()
    vecs = e.encode(["abc", "de"])
    assert len(vecs) == 2
    assert len(vecs[0]) == 3
    # normalized -> L2 norm ~1.0
    assert abs(sum(x * x for x in vecs[0]) ** 0.5 - 1.0) < 1e-5


def test_model_lazy_loaded_once(monkeypatch):
    calls = {"n": 0}

    def factory(name):
        calls["n"] += 1
        return _FakeST(name)

    monkeypatch.setattr(embed_mod, "SentenceTransformer", factory)
    e = Embedder()
    e.encode(["x"])
    e.encode(["y"])
    assert calls["n"] == 1  # loaded once, reused
