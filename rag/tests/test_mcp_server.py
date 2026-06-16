from amaterasu.rag import mcp_server


class _FakeEmbedder:
    def encode(self, texts):
        return [[0.0, 0.0, 1.0] for _ in texts]


class _FakeStore:
    def query(self, vector, where, k):
        return [{
            "document": "snippet", "distance": 0.1,
            "meta": {"doc_id": "CVE-1", "source": "watchstack", "url": "http://w",
                     "title": "T", "impact_tier": 0, "vuln_class": "rce",
                     "heading": "", "severity": "CRITICAL"},
        }]

    def stats(self):
        return {"chunks": 7}


def test_search_core_returns_dicts(monkeypatch):
    monkeypatch.setattr(mcp_server, "get_embedder", lambda: _FakeEmbedder())
    monkeypatch.setattr(mcp_server, "get_store", lambda: _FakeStore())
    out = mcp_server.search_core("blind ssrf", k=3, impact="rce")
    assert isinstance(out, list) and out
    assert out[0]["ref"] == "CVE-1"
    assert out[0]["impact_tier"] == 0
    assert out[0]["vuln_class"] == ["rce"]


def test_stats_core(monkeypatch):
    monkeypatch.setattr(mcp_server, "get_store", lambda: _FakeStore())
    assert mcp_server.stats_core() == {"chunks": 7}


def test_tools_registered():
    # FastMCP exposes registered tool names; both must be present.
    names = mcp_server.registered_tool_names()
    assert "rag_search" in names
    assert "rag_stats" in names
