# amaterasu RAG layer (sub-project C)

Impact-first retrieval over the bbd writeup + watchstack CVE corpora.

## Build the index

    python3 -m pip install -r amaterasu/requirements.txt
    python3 -m amaterasu.rag.build ingest        # chunk+tag+embed+store both corpora
    python3 -m amaterasu.rag.build reindex        # drop + rebuild
    python3 -m amaterasu.rag.build tag-only       # only rewrite tags:[] in frontmatter

## Query

    python3 -m amaterasu.rag.build query "blind ssrf to file read" --impact rce --k 8

Filters: `--impact <vuln-class>`, `--severity CRITICAL|HIGH`, `--min-year 2024`,
`--source bbd|watchstack`.

## MCP

`amaterasu/rag/mcp_server.py` exposes `rag_search` and `rag_stats`. Run with
`python3 -m amaterasu.rag.mcp_server`. Future sub-project A (Arsenal agent) calls
`rag_search` natively.

## How it works

- **Embeddings:** local `BAAI/bge-small-en-v1.5` (offline, $0).
- **Store:** ChromaDB at `amaterasu/rag/chroma/` (gitignored; rebuildable).
- **Chunking:** heading-aware; long sections windowed at ~384 words / 48 overlap;
  short CVE docs kept whole.
- **Tagging:** deterministic vuln-class dictionary + impact tier
  (RCE=0, CRITICAL=1, HIGH/ssrf-class=2, else 3).
- **Ranking:** `similarity − impact_tier × 0.05`, so high-impact matches float up.

Third-party intel for local research/matching only — not redistribution.
Attribution preserved via each hit's `ref` (CVE id or source URL).
