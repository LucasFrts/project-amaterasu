"""Constants for the amaterasu RAG layer."""
from __future__ import annotations

from pathlib import Path

# --- Embeddings (local, offline) ---
EMBED_MODEL = "BAAI/bge-small-en-v1.5"
# bge retrieval is asymmetric: prefix the QUERY only, never the documents.
QUERY_PREFIX = "Represent this sentence for searching relevant passages: "

# --- Vector store ---
RAG_DIR = Path("amaterasu/rag")
CHROMA_DIR = RAG_DIR / "chroma"
COLLECTION = "amaterasu"

# --- Corpora (input; produced by sub-projects B and B2) ---
BBD_POSTS = Path("amaterasu/knowledge-base/bugbountydaily/posts")
WS_POSTS = Path("amaterasu/knowledge-base/watchstack-cve/posts")
ARSENAL_SKILLS = Path("amaterasu/arsenal/skills")
TOOL_CARDS = Path("amaterasu/arsenal/tool-cards")

# --- Chunking (word-based; ~1.33 tokens/word, so 384 words ≈ 512 tokens) ---
CHUNK_MAX_WORDS = 384
CHUNK_OVERLAP_WORDS = 48

# --- Retrieval / impact ranking ---
RANK_WEIGHT = 0.05     # penalty subtracted per impact_tier from cosine similarity
OVERFETCH = 4          # fetch k*OVERFETCH candidates before re-ranking down to k
