"""#3 rag fit-to-cap: rag_search output must fit the agent's TOOL_OBS_CAP_BYTES so
the hunter reads the FULL retrieval instead of a 2KB head+tail of it (47/48 calls
were truncated in the 2026-10-17 run -> poor grounding -> invented paths)."""
import json

from amaterasu.rag import mcp_server
from amaterasu.rag.config import RAG_SNIPPET_CHARS, RAG_RESULT_MAX_BYTES


class _FakeEmbedder:
    def encode(self, texts):
        return [[0.0, 0.0, 1.0] for _ in texts]


def _big_store(n=8, doc_chars=1200):
    """n candidates, each with a large document; increasing distance = stable rank."""
    class _S:
        def query(self, vector, where, k):
            return [{
                "document": f"DOC{i} " + ("x" * doc_chars),
                "distance": 0.1 + i * 0.01,
                "meta": {"doc_id": f"CVE-{i}", "source": "watchstack",
                         "url": f"http://w/{i}", "title": f"T{i}", "impact_tier": 0,
                         "vuln_class": "rce", "heading": "H", "severity": "CRITICAL"},
            } for i in range(n)]

        def stats(self):
            return {"chunks": n}
    return _S()


def _run(monkeypatch, **kw):
    monkeypatch.setattr(mcp_server, "get_embedder", lambda: _FakeEmbedder())
    monkeypatch.setattr(mcp_server, "get_store", lambda: _big_store(**kw))
    return mcp_server.search_core("blind ssrf", k=8, impact="rce")


def test_result_fits_byte_budget(monkeypatch):
    out = _run(monkeypatch)
    assert len(json.dumps(out)) <= RAG_RESULT_MAX_BYTES


def test_each_snippet_truncated(monkeypatch):
    out = _run(monkeypatch)
    assert out
    for h in out:
        assert len(h["snippet"]) <= RAG_SNIPPET_CHARS


def test_keeps_top_ranked_drops_tail(monkeypatch):
    out = _run(monkeypatch)
    refs = [h["ref"] for h in out]
    # top-ranked (lowest distance = CVE-0) must survive; fitting drops from the tail
    assert "CVE-0" in refs
    assert len(out) < 8  # some tail dropped to fit


def test_never_empty_when_hits_exist(monkeypatch):
    # one gigantic hit: still return it (snippet hard-truncated), never zero
    out = _run(monkeypatch, n=1, doc_chars=50000)
    assert len(out) == 1
    assert len(out[0]["snippet"]) <= RAG_SNIPPET_CHARS
    assert len(json.dumps(out)) <= RAG_RESULT_MAX_BYTES


def test_small_result_unchanged(monkeypatch):
    # a short snippet is not padded/altered beyond truncation
    out = _run(monkeypatch, n=2, doc_chars=10)
    assert len(out) == 2
    assert out[0]["ref"] == "CVE-0"
