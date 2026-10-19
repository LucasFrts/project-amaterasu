"""MCP server exposing the amaterasu RAG index (read-only query surface)."""
from __future__ import annotations

import json
from dataclasses import asdict

from mcp.server.fastmcp import FastMCP

from amaterasu.rag.config import RAG_RESULT_MAX_BYTES, RAG_SNIPPET_CHARS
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


def _fit_to_cap(hits: list[dict]) -> list[dict]:
    """Truncate each hit's snippet and drop tail hits (keeping the top-ranked) so the
    JSON-serialized result lands under RAG_RESULT_MAX_BYTES — i.e. the hunter reads the
    FULL retrieval instead of a head+tail stub of it. Always returns >=1 hit when any
    exist (the top hit's snippet is hard-truncated if even it alone would overflow)."""
    fitted: list[dict] = []
    for h in hits:
        snip = h.get("snippet") or ""
        if len(snip) > RAG_SNIPPET_CHARS:
            h = {**h, "snippet": snip[:RAG_SNIPPET_CHARS]}
        trial = fitted + [h]
        if len(json.dumps(trial)) <= RAG_RESULT_MAX_BYTES:
            fitted.append(h)
            continue
        if fitted:
            break  # budget reached — keep the higher-ranked hits already packed
        # first hit alone overflows (metadata + capped snippet): hard-shrink it so a
        # retrieval is never returned empty, then stop.
        over = len(json.dumps([h])) - RAG_RESULT_MAX_BYTES
        snip = h.get("snippet") or ""
        h = {**h, "snippet": snip[:max(0, len(snip) - over)]}
        fitted.append(h)
        break
    return fitted


def search_core(query: str, k: int = 8, impact: str | None = None,
                severity: str | None = None, min_year: int | None = None,
                source: str | None = None) -> list[dict]:
    hits = _query(query, k=k, impact=impact, severity=severity,
                  min_year=min_year, source=source,
                  embedder=get_embedder(), store=get_store())
    return _fit_to_cap([asdict(h) for h in hits])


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
        source: narrow to one corpus — "arsenal" (hunt SKILLS: methodology +
            payloads for a vuln class), "bbd" (public writeups), "watchstack"
            (CVEs), or "tool" (tool playbooks). Combine with `impact` to pull a
            class's own skill, e.g. source="arsenal", impact="ssrf".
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
