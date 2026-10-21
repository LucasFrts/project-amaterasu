"""Regression guard: the test suite must NEVER load the real embedding model.

The real `BAAI/bge-small-en-v1.5` load does two things that make the suite hang
or OOM in CI / on a contended box:
  1. a live Hugging Face Hub check on every load (network) -> an ssl recv that
     hangs for the whole per-test timeout when egress is blocked or slow;
  2. it grabs CUDA by default -> CUDA-OOM when other embedders hold the GPU.

No test needs real embeddings (every memory/rag test injects a fake). An autouse
fixture in the root conftest replaces `SentenceTransformer` with a deterministic
stand-in for every non-`slow` test. These tests assert that guard is in force so
an unguarded real load can't creep back in.
"""
from amaterasu.rag import embed as embed_mod


def test_sentence_transformer_is_the_fake_stand_in():
    # autouse conftest guard must have swapped the real class out
    assert "Fake" in embed_mod.SentenceTransformer.__name__, (
        "real SentenceTransformer is reachable in tests -> HF-hub network check "
        "+ CUDA load will hang/OOM the suite")


def test_default_embedder_encodes_without_the_real_model():
    vecs = embed_mod.Embedder().encode(["abc", "def"])
    assert len(vecs) == 2
    # fake matches the real bge-small width so it can query the persisted index
    assert len(vecs[0]) == 384
    assert all(isinstance(x, float) for x in vecs[0])
