"""Constants for the amaterasu RAG layer."""
from __future__ import annotations

from pathlib import Path

# All paths resolve relative to this file (cwd-independent). _PKG is the repo
# root (the `amaterasu/` package dir): rag/config.py -> rag -> amaterasu.
_PKG = Path(__file__).resolve().parent.parent

# --- Embeddings (local, offline) ---
EMBED_MODEL = "BAAI/bge-small-en-v1.5"
# bge retrieval is asymmetric: prefix the QUERY only, never the documents.
QUERY_PREFIX = "Represent this sentence for searching relevant passages: "

# --- Vector store ---
RAG_DIR = _PKG / "rag"
CHROMA_DIR = RAG_DIR / "chroma"
COLLECTION = "amaterasu"

# --- Corpora (input; produced by sub-projects B and B2) ---
BBD_POSTS = _PKG / "knowledge-base" / "bugbountydaily" / "posts"
WS_POSTS = _PKG / "knowledge-base" / "watchstack-cve" / "posts"
ARSENAL_SKILLS = _PKG / "arsenal" / "skills"
TOOL_CARDS = _PKG / "arsenal" / "tool-cards"
TECHNIQUE_KB = _PKG / "knowledge-base" / "technique-kb"

# Hash manifest of the ingested skill files; lets a test detect skills edited
# without a re-ingest. Rebuilt by `rag.build ingest`; gitignored like the index.
SKILL_MANIFEST = RAG_DIR / "skill-manifest.json"

# --- Chunking (word-based; ~1.33 tokens/word, so 384 words ≈ 512 tokens) ---
CHUNK_MAX_WORDS = 384
CHUNK_OVERLAP_WORDS = 48

# --- Retrieval / impact ranking ---
RANK_WEIGHT = 0.05     # penalty subtracted per impact_tier from cosine similarity
OVERFETCH = 4          # fetch k*OVERFETCH candidates before re-ranking down to k

# --- MCP output fit-to-cap ---
# The agent appends a tool observation to its (per-turn re-sent) transcript, but
# truncates anything over agent/config.py:TOOL_OBS_CAP_BYTES (2048) to a head+tail
# stub. A raw rag_search returned ~9.6KB (k full chunk documents), so 47/48 calls in
# the 2026-10-17 run were truncated and the hunter read ~20% of its own retrieval ->
# poor grounding -> invented/unreachable paths. search_core now truncates each hit's
# snippet and drops tail hits (keeping the top-ranked) so the FULL result lands under
# the cap and is read in full. Kept below 2048 with margin for JSON overhead; mirror
# any change to TOOL_OBS_CAP_BYTES here (rag layer must not import agent/config).
RAG_SNIPPET_CHARS = 160      # per-hit snippet cap (enough to identify a technique/ref)
RAG_RESULT_MAX_BYTES = 1800  # total JSON budget for the rag_search result (< 2048)
