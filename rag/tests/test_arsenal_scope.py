"""S2: the RAG query path can scope to a class's own skill (source=arsenal +
impact=class), and the MCP tool advertises the arsenal source to the model."""
from amaterasu.rag.query import build_where


def test_build_where_scopes_arsenal_by_class():
    w = build_where(impact="ssrf", severity=None, min_year=None, source="arsenal")
    assert w == {"$and": [{"source": "arsenal"}, {"vc_ssrf": True}]}


def test_build_where_normalizes_hyphenated_class():
    w = build_where(impact="business-logic", severity=None, min_year=None, source="arsenal")
    assert {"vc_business_logic": True} in w["$and"]
    assert {"source": "arsenal"} in w["$and"]


def test_mcp_docstring_advertises_arsenal():
    from amaterasu.rag import mcp_server
    doc = mcp_server.rag_search.fn.__doc__ if hasattr(mcp_server.rag_search, "fn") \
        else mcp_server.rag_search.__doc__
    assert "arsenal" in doc
