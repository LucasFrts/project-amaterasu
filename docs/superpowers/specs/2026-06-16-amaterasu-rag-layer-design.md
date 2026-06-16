# amaterasu — RAG Layer (sub-project C)

**Date:** 2026-06-16
**Status:** Design approved, ready for implementation plan
**Project:** amaterasu (umbrella) → sub-project **C: RAG layer**

---

## 1. Context

amaterasu fuses workspace hacking capabilities into one impact-first bug-bounty
weapon (see `2026-06-16-amaterasu-bbd-scraper-design.md` §1). Build order:

- **B — bugbountydaily scraper** — DONE (619 writeup `.md`).
- **B2 — WatchStack CVE/PoC scraper** — DONE (713 CRITICAL/HIGH 2024–2026 CVE
  `.md`, all enriched).
- **C — RAG layer** — this spec. Embed + retrieve over the B + B2 corpora so the
  agent grounds its work in real exploit knowledge **without re-reading whole
  files** (token economy) and **ranks by impact** (north-star fit).
- **A — Arsenal** — fuse everything; the agent calls C's MCP tool.

**North-star fit (IMPACT-first).** The priority chain is
IMPACT → zero-days → context-applicable CVEs → RCE. C bakes this into retrieval:
every chunk carries an `impact_tier`, and the ranker boosts high-impact matches
above equally-similar low-impact ones. A query for a technique surfaces the
RCE/CRITICAL material first.

---

## 2. Corpus (input — already on disk)

| Source | Path | Count | Shape |
|---|---|---|---|
| bbd writeups | `amaterasu/knowledge-base/bugbountydaily/posts/*.md` | 619 | long, sectioned (~2k words), markdown headings |
| watchstack CVEs | `amaterasu/knowledge-base/watchstack-cve/posts/*.md` | 713 | short (~245 words), structured frontmatter |

Both files are YAML frontmatter + markdown body. Both reserve `tags: []`.

**bbd frontmatter:** `bbd_id, title, source_url, source_domain, published,
added, excerpt, content_source, extracted_with, word_count, fetched_at, tags`.

**watchstack frontmatter:** `cve_id, year, title, severity, cvss, vendor,
product, version_range, impact_vector, authentication, exploit_links,
detail_url, content_source, fetched_at, tags`.

---

## 3. Core decisions (locked in brainstorming)

| Decision | Choice | Rationale |
|---|---|---|
| Embeddings | **local `BAAI/bge-small-en-v1.5`** via `sentence-transformers` | $0, offline, fits token-economy + engine.py free-first philosophy. ~120MB model, CPU. |
| Vector store | **ChromaDB** persistent local (`amaterasu/rag/chroma/`) | batteries-included metadata `where` filters; no server. |
| Chunking | **heading-aware + 512-token size cap w/ overlap**; short docs whole | precision on long bbd writeups; CVE docs already short. |
| Tagging | **rule-based vuln-class dictionary + impact-tier** | deterministic, offline, $0; watchstack reuses `impact_vector`. |
| Query surface | **MCP server** (`rag_search`) over a library core; **build CLI** underneath | native for Claude agents (future A); CLI builds the index offline. |

---

## 4. Project skeleton

```
amaterasu/
├── rag/
│   ├── __init__.py
│   ├── config.py        # EMBED_MODEL, CHROMA_DIR, chunk params, corpus paths, rank weight
│   ├── chunk.py         # markdown -> chunks (heading-aware + size cap). PURE.
│   ├── tag.py           # rule-based vuln-class + impact-tier. PURE.
│   ├── embed.py         # bge-small wrapper (lazy load, batch encode)
│   ├── store.py         # ChromaDB persistent client: upsert / query(where) 
│   ├── ingest.py        # corpus -> parse -> chunk -> tag -> embed -> store
│   ├── query.py         # query(text, filters, k) -> ranked hits (impact re-rank)
│   ├── build.py         # CLI: ingest | reindex | tag-only | query
│   ├── mcp_server.py    # MCP tool: rag_search + rag_stats
│   └── tests/
│       ├── fixtures/
│       │   ├── bbd_sample.md          # one real long sectioned writeup
│       │   ├── watchstack_sample.md   # one real CVE doc
│       │   └── corpus_mini/           # 3 docs for end-to-end ingest test
│       ├── test_chunk.py
│       ├── test_tag.py
│       ├── test_query.py
│       ├── test_store.py
│       └── test_ingest.py
└── knowledge-base/        # (B + B2 corpora, input only)
```

`chunk.py` and `tag.py` are pure (zero I/O) → fully unit-testable on fixtures.

---

## 5. Architecture — isolated units

| Module | Input → Output | Responsibility |
|---|---|---|
| `config` | — | model id, paths, chunk size/overlap, rank weight `W`, vuln dictionary location |
| `chunk` | `(body: str, frontmatter: dict)` → `list[Chunk]` | heading-aware split + size cap + overlap; each `Chunk` inherits parent metadata |
| `tag` | `(title, body, frontmatter)` → `(vuln_class: list[str], impact_tier: int)` | deterministic dictionary scan; watchstack reuses `impact_vector` |
| `embed` | `list[str]` → `list[vector]` | lazy-load bge-small, batch encode (normalized) |
| `store` | chunks ↔ Chroma | `upsert(chunks)`, `query(vector, where, k)`; idempotent by chunk id |
| `ingest` | corpus dirs → store | parse frontmatter, drive chunk→tag→embed→store; optional `tag-only` writeback |
| `query` | `(text, filters, k)` → ranked hits | embed query, Chroma search+filter, **impact re-rank** |
| `build` | CLI | `ingest`/`reindex`/`tag-only`/`query` subcommands |
| `mcp_server` | MCP | `rag_search`, `rag_stats`; reads existing index, never builds |

**`Chunk`** = `{id, text, source, doc_id, title, url, severity, cvss, year,
vuln_class, impact_tier, heading, chunk_idx}`. `id` is stable
(`<doc_id>:<chunk_idx>`) so re-ingest upserts rather than duplicates.

---

## 6. Chunking (`chunk.py`)

1. **Short doc** (body ≤ `CHUNK_MAX_TOKENS`, e.g. watchstack CVEs): one chunk,
   whole body.
2. **Sectioned doc** (bbd writeups): split on markdown headings (`#`, `##`,
   `###`). Each section becomes a chunk, prefixed with its heading text.
3. **Oversized section** (> `CHUNK_MAX_TOKENS`, default **512**): sliding window,
   **64-token overlap**, until consumed.
4. Every chunk inherits the parent's frontmatter-derived metadata + its
   `heading` + `chunk_idx`.

Token counting: approximate via the bge-small tokenizer (or a word≈0.75-token
heuristic if loading the tokenizer in `chunk.py` is undesirable — config flag).

---

## 7. Tagging (`tag.py`) — deterministic, impact-first

**Vuln-class dictionary** (`VULN_CLASSES`): keyword/regex sets per class —
`rce, ssrf, sqli, xss, idor, xxe, ssti, lfi, rfi, path-traversal, auth-bypass,
priv-esc, deserialization, csrf, open-redirect, command-injection, race-condition,
account-takeover, info-disclosure`. Scan over `title + body` (case-insensitive,
word-boundary). A doc may carry multiple classes.

**watchstack shortcut:** map its structured `impact_vector` directly to a class
(e.g. `"Privilege Escalation"` → `priv-esc`, `"RCE"` → `rce`), then union with
body scan.

**`impact_tier`** (lower = hotter, drives ranking):

```
tier 0  RCE / unauth code exec   -> class ∈ {rce, command-injection, deserialization}
                                     OR impact_vector matches code-exec
tier 1  CRITICAL severity  OR  cvss >= 9.0
tier 2  HIGH severity OR cvss >= 7.0, OR class ∈
        {ssrf, sqli, auth-bypass, idor, account-takeover, xxe, ssti, lfi}
tier 3  everything else
```

bbd docs (no severity/cvss) get their tier from class alone (RCE→0, the
high-impact set→2, else 3).

**Writeback:** `build tag-only` writes the computed `vuln_class` list into each
`.md` frontmatter `tags: []` (in place, idempotent) and into Chroma metadata.
Full `ingest` does the same as it goes.

---

## 8. Store + retrieval (`store.py`, `query.py`)

**Chroma metadata per chunk:** `source, doc_id, title, url, severity, cvss,
year, vuln_class (comma-joined str — Chroma scalars only), impact_tier, heading,
chunk_idx`.

**Filters** (hard `where` before re-rank): `source`, `severity`, `min_year`
(→ `year >= n`), and `impact`/vuln-class membership.

**Re-rank** (after Chroma returns top-N by cosine similarity):

```
final_score = similarity − (impact_tier × W)
W default 0.05  (config)
```

A strong semantic match that is also tier-0 (RCE) outranks an equally-similar
tier-3 match. Ties broken by similarity. `k` results returned after re-rank.

**Hit shape:** `{title, source, url_or_cve_id, severity, impact_tier,
vuln_class, heading, snippet, score}`. Snippet = the chunk text (already small)
→ no full-doc reads, token-economical.

---

## 9. MCP server (`mcp_server.py`)

Primary tool:

```
rag_search(query: str,
           k: int = 8,
           impact: str | null = null,      # vuln-class filter, e.g. "rce"
           severity: str | null = null,    # CRITICAL | HIGH
           min_year: int | null = null,
           source: str | null = null)      # bbd | watchstack
  -> list[hit]   # §8 hit shape
```

Secondary: `rag_stats() -> {chunks, docs, by_source, by_tier}`.

The server opens the existing persistent Chroma dir read-only-ish (query path);
it **never builds** the index. Registered in `amaterasu/rag` MCP config; future A
calls `rag_search` natively.

---

## 10. Build CLI (`build.py`)

```bash
python -m amaterasu.rag.build ingest                 # chunk+tag+embed+store both corpora
python -m amaterasu.rag.build reindex                # drop collection + full rebuild
python -m amaterasu.rag.build tag-only               # re-run tagger, write tags:[] back to .md, no embed
python -m amaterasu.rag.build query "blind ssrf file read" --impact rce --k 8   # local debug, same path as MCP
```

`ingest` is incremental/idempotent (upsert by chunk id). `--limit N` caps docs
for dev/smoke runs.

---

## 11. Testing (TDD)

- **`test_chunk`** — heading split; oversized-section windowing w/ overlap;
  short-doc-whole; metadata + heading + chunk_idx inheritance. Fixtures from both
  real corpora.
- **`test_tag`** — each vuln-class fires on representative text; `impact_tier`
  mapping (RCE→0, CRITICAL→1, HIGH/ssrf→2, else 3); watchstack `impact_vector`
  reuse; no-match → `[]`/tier 3.
- **`test_query`** — re-rank ordering: tier-0 hit beats equal-similarity tier-3
  hit; filters narrow correctly. Fake embedder + in-memory/ephemeral store.
- **`test_store`** — upsert idempotency (re-ingest same chunk id → no dup);
  `where` filter correctness. Ephemeral Chroma client.
- **`test_ingest`** — end-to-end on `fixtures/corpus_mini/` (3 docs) → expected
  chunk count in store, tags written back.
- **One opt-in live smoke** — real bge-small + real Chroma, `ingest --limit 5`
  then `query`.

---

## 12. Dependencies

Add to `requirements.txt`: `chromadb`, `sentence-transformers`, `mcp`.
First `ingest` downloads the ~120MB bge-small model (one-time, cached by
`sentence-transformers`).

---

## 13. Non-goals (YAGNI)

- No re-embedding on every query (query vector only).
- No cross-encoder re-ranker (vector + impact_tier suffices at 1.3k docs).
- No web UI.
- No LLM tagging (deterministic dictionary now; LLM enrichment is a future hook).
- No A-agent wiring (project A consumes `rag_search`; not built here).

---

## 14. Open considerations

- **Tokenizer in `chunk.py`:** loading the bge tokenizer couples chunk to the
  model. Default to the word≈0.75-token heuristic (pure, fast); config flag to
  use the real tokenizer if chunk boundaries prove sloppy.
- **vuln_class storage:** Chroma metadata values must be scalars → store as
  comma-joined string; membership filter does substring/`in` match. Keep the
  list form in the hit output for the caller.
- **Corpus growth:** when B/B2 re-run and add docs, `ingest` upserts new chunks;
  unchanged docs are no-ops (stable ids). No full rebuild needed unless schema
  changes (`reindex`).
- **Attribution:** every hit carries `url`/`cve_id` + source — research/matching
  grounding only, preserves provenance, consistent with B/B2 non-redistribution.
