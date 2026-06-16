"""MCP server exposing the amaterasu RAG index (read-only query surface)."""
from __future__ import annotations

from dataclasses import asdict

from mcp.server.fastmcp import FastMCP

from amaterasu.rag.query import query as _query

mcp = FastMCP("amaterasu-rag")

# Lazily-built singletons so importing this module (e.g. in tests) is cheap and
# does not load the embedding model or open Chroma.
_embedder = None
_store = None


def get_embedder():
    global _embedder
    if _embedder is None:
        from amaterasu.rag.embed import Embedder
        _embedder = Embedder()
    return _embedder


def get_store():
    global _store
    if _store is None:
        from amaterasu.rag.store import Store
        _store = Store()
    return _store


def search_core(query: str, k: int = 8, impact: str | None = None,
                severity: str | None = None, min_year: int | None = None,
                source: str | None = None) -> list[dict]:
    hits = _query(query, k=k, impact=impact, severity=severity,
                  min_year=min_year, source=source,
                  embedder=get_embedder(), store=get_store())
    return [asdict(h) for h in hits]


def stats_core() -> dict:
    return get_store().stats()


@mcp.tool()
def rag_search(query: str, k: int = 8, impact: str | None = None,
               severity: str | None = None, min_year: int | None = None,
               source: str | None = None) -> list[dict]:
    """Search the amaterasu exploit knowledge base.

    Args:
        query: natural-language search (technique, product, vuln class).
        k: number of results.
        impact: filter by vuln class, e.g. "rce", "ssrf", "sqli".
        severity: "CRITICAL" or "HIGH" (watchstack CVEs).
        min_year: only CVEs from this year onward (watchstack).
        source: "bbd" (writeups) or "watchstack" (CVEs).
    Returns impact-ranked hits with title, source, ref, snippet.
    """
    return search_core(query, k, impact, severity, min_year, source)


@mcp.tool()
def rag_stats() -> dict:
    """Return index statistics (chunk count)."""
    return stats_core()


def registered_tool_names() -> list[str]:
    """Names of registered MCP tools (used by tests; FastMCP API may vary)."""
    import asyncio
    tools = asyncio.run(mcp.list_tools())
    return [t.name for t in tools]


if __name__ == "__main__":
    mcp.run()
