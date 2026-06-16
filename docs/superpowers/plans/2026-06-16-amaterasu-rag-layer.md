# amaterasu RAG Layer (sub-project C) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a local, offline RAG layer over the bbd + watchstack corpora (1,332 `.md` docs) that retrieves impact-ranked, attributed chunks via an MCP `rag_search` tool.

**Architecture:** Pure chunking (heading-aware + word-cap windows) and pure rule-based vuln-class/impact-tier tagging feed a `bge-small` embedder and a persistent ChromaDB collection. A `query()` core embeds the query, applies Chroma metadata filters, then re-ranks by `similarity − impact_tier×W` so RCE/CRITICAL matches float up. A build CLI constructs the index offline; an MCP server exposes querying.

**Tech Stack:** Python 3.10, `sentence-transformers` (BAAI/bge-small-en-v1.5), `chromadb`, `mcp`, `pyyaml` (already installed), `pytest`.

**Conventions (match existing scraper modules):**
- All modules start with `from __future__ import annotations`.
- Tests are plain pytest functions; fixtures loaded via `Path(__file__).parent / "fixtures" / ...`.
- Run tests from the workspace root (`/home/lucas/projects/bug-bounty`) so the absolute import root `amaterasu.*` resolves. All commands below assume that CWD.
- `chunk.py` and `tag.py` are PURE (no I/O) — fully unit-testable.

---

### Task 1: Package skeleton + config + requirements

**Files:**
- Create: `amaterasu/rag/__init__.py`
- Create: `amaterasu/rag/tests/__init__.py`
- Create: `amaterasu/rag/tests/fixtures/.gitkeep`
- Create: `amaterasu/rag/config.py`
- Create: `amaterasu/requirements.txt`
- Modify: `.gitignore`

- [ ] **Step 1: Create the package init files (empty)**

Create `amaterasu/rag/__init__.py` with a single line:

```python
"""amaterasu RAG layer (sub-project C)."""
```

Create `amaterasu/rag/tests/__init__.py` empty (zero bytes) and `amaterasu/rag/tests/fixtures/.gitkeep` empty (zero bytes).

- [ ] **Step 2: Write `config.py`**

Create `amaterasu/rag/config.py`:

```python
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

# --- Chunking (word-based; ~1.33 tokens/word, so 384 words ≈ 512 tokens) ---
CHUNK_MAX_WORDS = 384
CHUNK_OVERLAP_WORDS = 48

# --- Retrieval / impact ranking ---
RANK_WEIGHT = 0.05     # penalty subtracted per impact_tier from cosine similarity
OVERFETCH = 4          # fetch k*OVERFETCH candidates before re-ranking down to k
```

- [ ] **Step 3: Write `amaterasu/requirements.txt`**

Create `amaterasu/requirements.txt`:

```
# amaterasu RAG layer (sub-project C) dependencies.
# pyyaml is already present in the environment (frontmatter parsing).
chromadb>=0.5
sentence-transformers>=3.0
mcp>=1.0
```

- [ ] **Step 4: Ignore the Chroma index in git**

Append to `.gitignore` (the persistent vector DB is a build artifact, not source):

```
# amaterasu RAG vector index (rebuildable via `python -m amaterasu.rag.build ingest`)
amaterasu/rag/chroma/
```

- [ ] **Step 5: Verify the package imports**

Run: `python -c "import amaterasu.rag.config as c; print(c.EMBED_MODEL, c.CHUNK_MAX_WORDS)"`
Expected: `BAAI/bge-small-en-v1.5 384`

- [ ] **Step 6: Commit**

```bash
git add amaterasu/rag/__init__.py amaterasu/rag/tests/__init__.py \
        amaterasu/rag/tests/fixtures/.gitkeep amaterasu/rag/config.py \
        amaterasu/requirements.txt .gitignore
git commit -m "feat(rag): package skeleton, config, deps for amaterasu RAG layer"
```

---

### Task 2: `chunk.py` — heading-aware chunking (PURE)

**Files:**
- Create: `amaterasu/rag/chunk.py`
- Test: `amaterasu/rag/tests/test_chunk.py`

- [ ] **Step 1: Write the failing tests**

Create `amaterasu/rag/tests/test_chunk.py`:

```python
from amaterasu.rag.chunk import Chunk, chunk_document

META = {
    "source": "bbd", "doc_id": "bbd_100",
    "title": "Blind SSRF", "url": "https://x.com/p",
    "severity": None, "cvss": None, "year": None,
}


def test_two_headings_two_chunks():
    body = "## Setup\nFirst part text.\n\n## Exploit\nSecond part text."
    chunks = chunk_document(body, META)
    assert len(chunks) == 2
    assert chunks[0].heading == "Setup"
    assert chunks[1].heading == "Exploit"
    assert chunks[0].id == "bbd_100:0"
    assert chunks[1].id == "bbd_100:1"
    assert "First part text." in chunks[0].text
    # heading is prepended into the chunk text for retrieval context
    assert chunks[0].text.startswith("Setup")


def test_metadata_inherited():
    body = "## H\nbody"
    c = chunk_document(body, META)[0]
    assert c.source == "bbd"
    assert c.doc_id == "bbd_100"
    assert c.title == "Blind SSRF"
    assert c.url == "https://x.com/p"
    # tag fields default until ingest stamps them
    assert c.vuln_class == []
    assert c.impact_tier == 3


def test_no_heading_short_doc_single_whole_chunk():
    body = "A short CVE description with no markdown headings at all."
    chunks = chunk_document(body, META)
    assert len(chunks) == 1
    assert chunks[0].heading == ""
    assert chunks[0].chunk_idx == 0
    assert chunks[0].text == body


def test_oversized_section_windows_with_overlap():
    words = " ".join(f"w{i}" for i in range(900))  # > CHUNK_MAX_WORDS (384)
    body = f"## Big\n{words}"
    chunks = chunk_document(body, META)
    assert len(chunks) >= 3                      # 900 words / (384-48 stride) -> 3 windows
    assert all(c.heading == "Big" for c in chunks)
    # consecutive windows overlap (last 48 words of one start the next)
    tail = chunks[0].text.split()[-48:]
    head = chunks[1].text.split()
    assert tail == head[:48] or tail == head[1:49]  # heading token may shift index by 1


def test_empty_body_yields_no_chunks():
    assert chunk_document("   \n  ", META) == []
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m pytest amaterasu/rag/tests/test_chunk.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'amaterasu.rag.chunk'`

- [ ] **Step 3: Write `chunk.py`**

Create `amaterasu/rag/chunk.py`:

```python
"""Pure heading-aware chunking of markdown bodies into embeddable units."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from amaterasu.rag.config import CHUNK_MAX_WORDS, CHUNK_OVERLAP_WORDS

_HEADING_RE = re.compile(r"^#{1,6}\s+(.*)$")


@dataclass
class Chunk:
    id: str
    text: str
    heading: str
    chunk_idx: int
    source: str
    doc_id: str
    title: str
    url: str
    severity: str | None = None
    cvss: float | None = None
    year: int | None = None
    vuln_class: list[str] = field(default_factory=list)  # stamped by ingest
    impact_tier: int = 3                                  # stamped by ingest


def _split_sections(body: str) -> list[tuple[str, str]]:
    """Return (heading, text) sections. No headings -> one ('', body) section."""
    sections: list[tuple[str, str]] = []
    cur_head = ""
    cur: list[str] = []
    for line in body.splitlines():
        m = _HEADING_RE.match(line)
        if m:
            if cur:
                sections.append((cur_head, "\n".join(cur).strip()))
            cur_head = m.group(1).strip()
            cur = []
        else:
            cur.append(line)
    if cur:
        sections.append((cur_head, "\n".join(cur).strip()))
    return [(h, t) for (h, t) in sections if t]


def _window(text: str, max_words: int, overlap: int) -> list[str]:
    words = text.split()
    if len(words) <= max_words:
        return [text]
    stride = max_words - overlap
    out: list[str] = []
    start = 0
    while start < len(words):
        out.append(" ".join(words[start:start + max_words]))
        if start + max_words >= len(words):
            break
        start += stride
    return out


def chunk_document(body: str, meta: dict) -> list[Chunk]:
    sections = _split_sections(body)
    chunks: list[Chunk] = []
    idx = 0
    for head, text in sections:
        for piece in _window(text, CHUNK_MAX_WORDS, CHUNK_OVERLAP_WORDS):
            ctext = f"{head}\n\n{piece}" if head else piece
            chunks.append(Chunk(
                id=f"{meta['doc_id']}:{idx}",
                text=ctext,
                heading=head,
                chunk_idx=idx,
                source=meta["source"],
                doc_id=meta["doc_id"],
                title=meta["title"],
                url=meta["url"],
                severity=meta.get("severity"),
                cvss=meta.get("cvss"),
                year=meta.get("year"),
            ))
            idx += 1
    return chunks
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest amaterasu/rag/tests/test_chunk.py -v`
Expected: PASS (5 passed)

- [ ] **Step 5: Commit**

```bash
git add amaterasu/rag/chunk.py amaterasu/rag/tests/test_chunk.py
git commit -m "feat(rag): heading-aware chunking with word-cap windows"
```

---

### Task 3: `tag.py` — rule-based vuln-class + impact-tier (PURE)

**Files:**
- Create: `amaterasu/rag/tag.py`
- Test: `amaterasu/rag/tests/test_tag.py`

- [ ] **Step 1: Write the failing tests**

Create `amaterasu/rag/tests/test_tag.py`:

```python
from amaterasu.rag.tag import tag_document, VULN_CLASSES


def test_rce_classified_tier0():
    classes, tier = tag_document("Some Product RCE", "remote code execution chain", None, None, None)
    assert "rce" in classes
    assert tier == 0


def test_ssrf_high_tier2():
    classes, tier = tag_document("Blind SSRF", "server-side request forgery to file read", None, None, None)
    assert "ssrf" in classes
    assert tier == 2


def test_critical_severity_tier1_without_rce():
    classes, tier = tag_document("Auth issue", "login bypass found", "CRITICAL", 9.8, None)
    assert "auth-bypass" in classes
    assert tier == 1   # CRITICAL but not RCE -> tier 1


def test_watchstack_impact_vector_reused():
    # impact_vector text is scanned just like the body
    classes, tier = tag_document("CVE thing", "patch notes", "HIGH", 7.5,
                                 impact_vector="Privilege Escalation")
    assert "priv-esc" in classes
    assert tier == 2


def test_no_match_empty_tier3():
    classes, tier = tag_document("Boring", "nothing exploitable here", None, None, None)
    assert classes == []
    assert tier == 3


def test_multiple_classes():
    classes, _ = tag_document("Combo", "sql injection leading to rce", None, None, None)
    assert "sqli" in classes and "rce" in classes


def test_dictionary_has_core_classes():
    for cls in ("rce", "ssrf", "sqli", "xss", "idor", "ssti", "lfi"):
        assert cls in VULN_CLASSES
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m pytest amaterasu/rag/tests/test_tag.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'amaterasu.rag.tag'`

- [ ] **Step 3: Write `tag.py`**

Create `amaterasu/rag/tag.py`:

```python
"""Deterministic, offline vuln-class + impact-tier tagging."""
from __future__ import annotations

import re

# Each class -> list of case-insensitive regex patterns scanned over the doc text.
VULN_CLASSES: dict[str, list[str]] = {
    "rce": [r"\brce\b", r"remote code execution", r"\bcode execution\b"],
    "command-injection": [r"command injection", r"\bos command\b", r"shell injection"],
    "deserialization": [r"deserializ", r"object injection"],
    "ssrf": [r"\bssrf\b", r"server.?side request forgery"],
    "sqli": [r"\bsqli\b", r"sql injection"],
    "xss": [r"\bxss\b", r"cross.?site scripting"],
    "idor": [r"\bidor\b", r"insecure direct object", r"broken object level"],
    "xxe": [r"\bxxe\b", r"xml external entity"],
    "ssti": [r"\bssti\b", r"server.?side template injection", r"template injection"],
    "lfi": [r"\blfi\b", r"local file inclusion", r"arbitrary file read"],
    "rfi": [r"\brfi\b", r"remote file inclusion"],
    "path-traversal": [r"path traversal", r"directory traversal"],
    "auth-bypass": [r"auth(?:entication)? bypass", r"login bypass"],
    "priv-esc": [r"privilege escalation", r"\bprivesc\b"],
    "csrf": [r"\bcsrf\b", r"cross.?site request forgery"],
    "open-redirect": [r"open redirect"],
    "race-condition": [r"race condition", r"\btoctou\b"],
    "account-takeover": [r"account takeover", r"\bato\b"],
    "info-disclosure": [r"information disclosure", r"sensitive data exposure", r"info leak"],
}

_COMPILED: dict[str, list[re.Pattern]] = {
    cls: [re.compile(p, re.I) for p in pats] for cls, pats in VULN_CLASSES.items()
}

_TIER0 = {"rce", "command-injection", "deserialization"}
_TIER2 = {"ssrf", "sqli", "auth-bypass", "idor", "account-takeover", "xxe", "ssti", "lfi"}


def _scan_classes(text: str) -> list[str]:
    found = [cls for cls, pats in _COMPILED.items()
             if any(p.search(text) for p in pats)]
    return found  # dict insertion order is stable & deterministic


def _impact_tier(classes: list[str], severity: str | None, cvss: float | None) -> int:
    cset = set(classes)
    if _TIER0 & cset:
        return 0
    if severity == "CRITICAL" or (cvss is not None and cvss >= 9.0):
        return 1
    if severity == "HIGH" or (cvss is not None and cvss >= 7.0) or (_TIER2 & cset):
        return 2
    return 3


def tag_document(title: str, body: str, severity: str | None,
                 cvss: float | None, impact_vector: str | None = None) -> tuple[list[str], int]:
    """Return (vuln_class list, impact_tier). Pure; deterministic."""
    text = " ".join(filter(None, [title, body, impact_vector]))
    classes = _scan_classes(text)
    return classes, _impact_tier(classes, severity, cvss)
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest amaterasu/rag/tests/test_tag.py -v`
Expected: PASS (7 passed)

- [ ] **Step 5: Commit**

```bash
git add amaterasu/rag/tag.py amaterasu/rag/tests/test_tag.py
git commit -m "feat(rag): rule-based vuln-class + impact-tier tagging"
```

---

### Task 4: `embed.py` — bge-small wrapper

**Files:**
- Create: `amaterasu/rag/embed.py`
- Test: `amaterasu/rag/tests/test_embed.py`

- [ ] **Step 1: Write the failing test (mocked model — no network)**

Create `amaterasu/rag/tests/test_embed.py`:

```python
import numpy as np

from amaterasu.rag import embed as embed_mod
from amaterasu.rag.embed import Embedder


class _FakeST:
    """Stand-in for SentenceTransformer: returns deterministic unit vectors."""
    def __init__(self, name):
        self.name = name

    def encode(self, texts, normalize_embeddings=True, batch_size=64):
        arr = np.array([[float(len(t)), 1.0, 2.0] for t in texts], dtype="float32")
        if normalize_embeddings:
            arr = arr / np.linalg.norm(arr, axis=1, keepdims=True)
        return arr


def test_encode_returns_list_of_vectors(monkeypatch):
    monkeypatch.setattr(embed_mod, "SentenceTransformer", _FakeST)
    e = Embedder()
    vecs = e.encode(["abc", "de"])
    assert len(vecs) == 2
    assert len(vecs[0]) == 3
    # normalized -> L2 norm ~1.0
    assert abs(sum(x * x for x in vecs[0]) ** 0.5 - 1.0) < 1e-5


def test_model_lazy_loaded_once(monkeypatch):
    calls = {"n": 0}

    def factory(name):
        calls["n"] += 1
        return _FakeST(name)

    monkeypatch.setattr(embed_mod, "SentenceTransformer", factory)
    e = Embedder()
    e.encode(["x"])
    e.encode(["y"])
    assert calls["n"] == 1  # loaded once, reused
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m pytest amaterasu/rag/tests/test_embed.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'amaterasu.rag.embed'`

- [ ] **Step 3: Write `embed.py`**

Create `amaterasu/rag/embed.py`:

```python
"""Local sentence-transformers embedding wrapper (lazy-loaded)."""
from __future__ import annotations

from amaterasu.rag.config import EMBED_MODEL

try:  # imported lazily-friendly; real dep only needed at encode time
    from sentence_transformers import SentenceTransformer
except ImportError:  # pragma: no cover - exercised only without the dep installed
    SentenceTransformer = None  # type: ignore


class Embedder:
    """Wraps BAAI/bge-small-en-v1.5. Loads the model on first encode()."""

    def __init__(self, model_name: str = EMBED_MODEL):
        self._model_name = model_name
        self._model = None

    def _load(self):
        if self._model is None:
            if SentenceTransformer is None:  # pragma: no cover
                raise RuntimeError(
                    "sentence-transformers not installed; "
                    "pip install -r amaterasu/requirements.txt")
            self._model = SentenceTransformer(self._model_name)
        return self._model

    def encode(self, texts: list[str]) -> list[list[float]]:
        model = self._load()
        arr = model.encode(texts, normalize_embeddings=True, batch_size=64)
        return [list(map(float, row)) for row in arr]
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python -m pytest amaterasu/rag/tests/test_embed.py -v`
Expected: PASS (2 passed)

- [ ] **Step 5: Commit**

```bash
git add amaterasu/rag/embed.py amaterasu/rag/tests/test_embed.py
git commit -m "feat(rag): lazy-loaded bge-small embedder"
```

---

### Task 5: `store.py` — ChromaDB persistence + metadata

**Files:**
- Create: `amaterasu/rag/store.py`
- Test: `amaterasu/rag/tests/test_store.py`

**Note on metadata:** Chroma metadata values must be scalars (str/int/float/bool) and cannot be `None`. So we omit `None`-valued keys, store `vuln_class` as a comma-joined string for display, AND stamp a boolean `vc_<class>` key per class (hyphens → underscores) so impact/class filtering is a clean `where`.

- [ ] **Step 1: Write the failing tests (real Chroma on a tmp dir)**

Create `amaterasu/rag/tests/test_store.py`:

```python
import pytest

from amaterasu.rag.chunk import Chunk
from amaterasu.rag.store import Store, chunk_metadata


def _chunk(cid, tier, classes, severity=None, year=None, source="watchstack"):
    return Chunk(
        id=cid, text=f"text {cid}", heading="", chunk_idx=0,
        source=source, doc_id=cid.split(":")[0], title="T", url="http://u",
        severity=severity, cvss=None, year=year,
        vuln_class=classes, impact_tier=tier,
    )


def test_chunk_metadata_omits_none_and_adds_vc_keys():
    m = chunk_metadata(_chunk("a:0", 0, ["rce", "auth-bypass"]))
    assert "severity" not in m and "cvss" not in m and "year" not in m
    assert m["vuln_class"] == "rce,auth-bypass"
    assert m["impact_tier"] == 0
    assert m["vc_rce"] is True
    assert m["vc_auth_bypass"] is True


def test_chunk_metadata_keeps_present_scalars():
    m = chunk_metadata(_chunk("a:0", 1, ["sqli"], severity="CRITICAL", year=2025))
    assert m["severity"] == "CRITICAL"
    assert m["year"] == 2025


def test_upsert_is_idempotent(tmp_path):
    store = Store(path=tmp_path / "chroma", name="t")
    c = _chunk("a:0", 2, ["ssrf"])
    store.upsert([c], [[0.1, 0.2, 0.3]])
    store.upsert([c], [[0.1, 0.2, 0.3]])   # same id again
    assert store.stats()["chunks"] == 1


def test_query_where_filter(tmp_path):
    store = Store(path=tmp_path / "chroma", name="t")
    store.upsert(
        [_chunk("a:0", 0, ["rce"]), _chunk("b:0", 2, ["ssrf"])],
        [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0]],
    )
    hits = store.query([1.0, 0.0, 0.0], where={"vc_rce": True}, k=5)
    assert len(hits) == 1
    assert hits[0]["meta"]["doc_id"] == "a"
    assert "distance" in hits[0] and "document" in hits[0]
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m pytest amaterasu/rag/tests/test_store.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'amaterasu.rag.store'`

- [ ] **Step 3: Write `store.py`**

Create `amaterasu/rag/store.py`:

```python
"""ChromaDB-backed vector store with impact-aware metadata."""
from __future__ import annotations

from pathlib import Path

import chromadb

from amaterasu.rag.chunk import Chunk
from amaterasu.rag.config import CHROMA_DIR, COLLECTION


def chunk_metadata(c: Chunk) -> dict:
    """Chroma-safe metadata: scalars only, no None, plus per-class boolean keys."""
    meta: dict = {
        "source": c.source,
        "doc_id": c.doc_id,
        "title": c.title,
        "url": c.url,
        "heading": c.heading or "",
        "chunk_idx": c.chunk_idx,
        "impact_tier": c.impact_tier,
        "vuln_class": ",".join(c.vuln_class),
    }
    if c.severity:
        meta["severity"] = c.severity
    if c.cvss is not None:
        meta["cvss"] = float(c.cvss)
    if c.year is not None:
        meta["year"] = int(c.year)
    for cls in c.vuln_class:
        meta[f"vc_{cls.replace('-', '_')}"] = True
    return meta


class Store:
    def __init__(self, path: Path | str = CHROMA_DIR, name: str = COLLECTION):
        self.client = chromadb.PersistentClient(path=str(path))
        self.name = name
        self.col = self.client.get_or_create_collection(
            name, metadata={"hnsw:space": "cosine"})

    def upsert(self, chunks: list[Chunk], vectors: list[list[float]]) -> None:
        if not chunks:
            return
        self.col.upsert(
            ids=[c.id for c in chunks],
            embeddings=vectors,
            documents=[c.text for c in chunks],
            metadatas=[chunk_metadata(c) for c in chunks],
        )

    def query(self, vector: list[float], where: dict | None, k: int) -> list[dict]:
        res = self.col.query(
            query_embeddings=[vector],
            where=where or None,
            n_results=k,
            include=["documents", "metadatas", "distances"],
        )
        out: list[dict] = []
        ids = res.get("ids", [[]])[0]
        for i in range(len(ids)):
            out.append({
                "document": res["documents"][0][i],
                "meta": res["metadatas"][0][i],
                "distance": res["distances"][0][i],
            })
        return out

    def reset(self) -> None:
        """Drop and recreate the collection (used by `build reindex`)."""
        self.client.delete_collection(self.name)
        self.col = self.client.get_or_create_collection(
            self.name, metadata={"hnsw:space": "cosine"})

    def stats(self) -> dict:
        return {"chunks": self.col.count()}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest amaterasu/rag/tests/test_store.py -v`
Expected: PASS (4 passed)

- [ ] **Step 5: Commit**

```bash
git add amaterasu/rag/store.py amaterasu/rag/tests/test_store.py
git commit -m "feat(rag): ChromaDB store with impact-aware metadata"
```

---

### Task 6: `ingest.py` — frontmatter parse → chunk → tag → stamp; tag writeback

**Files:**
- Create: `amaterasu/rag/ingest.py`
- Test: `amaterasu/rag/tests/test_ingest.py`
- Create fixtures (in the test, written to `tmp_path`)

- [ ] **Step 1: Write the failing tests**

Create `amaterasu/rag/tests/test_ingest.py`:

```python
from amaterasu.rag.ingest import parse_md, meta_from_frontmatter, build_chunks, write_tags

WS_DOC = '''---
cve_id: CVE-2025-6254
year: 2025
title: "Doctreat RCE"
severity: CRITICAL
cvss: 9.8
vendor: "Doctreat"
product: "Doctreat plugin"
version_range: "<=1.6.8"
impact_vector: "RCE"
authentication: "Authenticated"
exploit_links:
  - https://github.com/x/poc
detail_url: https://watchstack.io/intel/cve/CVE-2025-6254
content_source: detail
fetched_at: 2026-06-16T11:29:21Z
tags: []
---

Body describing remote code execution.'''

BBD_DOC = '''---
bbd_id: 100
title: "Blind SSRF to file read"
source_url: https://xbow.com/blog/p
source_domain: xbow.com
published: null
added: 2025-07-29
excerpt: "x"
content_source: full
extracted_with: static
word_count: 100
fetched_at: 2026-06-16T04:15:02Z
tags: []
---

## Intro
server-side request forgery details here.'''


def test_parse_md_splits_frontmatter_and_body():
    fm, body = parse_md(WS_DOC)
    assert fm["cve_id"] == "CVE-2025-6254"
    assert body.strip().startswith("Body describing")


def test_meta_from_watchstack():
    fm, _ = parse_md(WS_DOC)
    m = meta_from_frontmatter(fm, "watchstack")
    assert m["doc_id"] == "CVE-2025-6254"
    assert m["url"] == "https://watchstack.io/intel/cve/CVE-2025-6254"
    assert m["severity"] == "CRITICAL"
    assert m["impact_vector"] == "RCE"


def test_meta_from_bbd_prefixes_doc_id():
    fm, _ = parse_md(BBD_DOC)
    m = meta_from_frontmatter(fm, "bbd")
    assert m["doc_id"] == "bbd_100"
    assert m["url"] == "https://xbow.com/blog/p"
    assert m["severity"] is None


def test_build_chunks_stamps_tags_and_tier():
    fm, body = parse_md(WS_DOC)
    chunks = build_chunks(fm, body, "watchstack")
    assert chunks                        # at least one chunk
    assert "rce" in chunks[0].vuln_class
    assert chunks[0].impact_tier == 0    # RCE -> tier 0
    assert all(c.impact_tier == 0 for c in chunks)  # doc-level tier on every chunk


def test_build_chunks_bbd_tags_from_body():
    fm, body = parse_md(BBD_DOC)
    chunks = build_chunks(fm, body, "bbd")
    assert "ssrf" in chunks[0].vuln_class
    assert chunks[0].impact_tier == 2    # ssrf, no severity -> tier 2


def test_write_tags_replaces_only_frontmatter_line(tmp_path):
    p = tmp_path / "doc.md"
    p.write_text(BBD_DOC)
    write_tags(p, ["ssrf", "lfi"])
    text = p.read_text()
    assert "tags: [ssrf, lfi]" in text
    assert text.count("tags:") == 1       # body untouched
    # body content preserved
    assert "server-side request forgery details" in text
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m pytest amaterasu/rag/tests/test_ingest.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'amaterasu.rag.ingest'`

- [ ] **Step 3: Write `ingest.py`**

Create `amaterasu/rag/ingest.py`:

```python
"""Parse corpus .md -> chunk -> tag -> stamp -> (embed+store). Tag writeback."""
from __future__ import annotations

import re
from pathlib import Path

import yaml

from amaterasu.rag.chunk import Chunk, chunk_document
from amaterasu.rag.config import BBD_POSTS, WS_POSTS
from amaterasu.rag.tag import tag_document

_FRONTMATTER_RE = re.compile(r"^---\n(.*?)\n---\n(.*)$", re.S)


def parse_md(text: str) -> tuple[dict, str]:
    m = _FRONTMATTER_RE.match(text)
    if not m:
        raise ValueError("no YAML frontmatter found")
    return yaml.safe_load(m.group(1)) or {}, m.group(2)


def meta_from_frontmatter(fm: dict, source: str) -> dict:
    if source == "watchstack":
        return {
            "source": "watchstack",
            "doc_id": fm["cve_id"],
            "title": fm.get("title", ""),
            "url": fm.get("detail_url", ""),
            "severity": fm.get("severity"),
            "cvss": fm.get("cvss"),
            "year": fm.get("year"),
            "impact_vector": fm.get("impact_vector"),
        }
    return {
        "source": "bbd",
        "doc_id": f"bbd_{fm['bbd_id']}",
        "title": fm.get("title", ""),
        "url": fm.get("source_url", ""),
        "severity": None,
        "cvss": None,
        "year": None,
        "impact_vector": None,
    }


def build_chunks(fm: dict, body: str, source: str) -> list[Chunk]:
    meta = meta_from_frontmatter(fm, source)
    classes, tier = tag_document(
        meta["title"], body, meta["severity"], meta["cvss"], meta["impact_vector"])
    chunks = chunk_document(body, meta)
    for c in chunks:
        c.vuln_class = classes
        c.impact_tier = tier
    return chunks


def write_tags(path: Path, classes: list[str]) -> None:
    """Rewrite the (first/frontmatter) `tags:` line in place. Idempotent."""
    text = path.read_text(encoding="utf-8")
    rendered = "[]" if not classes else "[" + ", ".join(classes) + "]"
    new = re.sub(r"^tags:.*$", f"tags: {rendered}", text, count=1, flags=re.M)
    path.write_text(new, encoding="utf-8")


def _iter_corpus(limit: int | None):
    """Yield (path, source) across both corpora."""
    seen = 0
    for posts, source in ((WS_POSTS, "watchstack"), (BBD_POSTS, "bbd")):
        if not posts.exists():
            continue
        for path in sorted(posts.glob("*.md")):
            yield path, source
            seen += 1
            if limit is not None and seen >= limit:
                return


def ingest_corpus(embedder, store, limit: int | None = None,
                  writeback: bool = True) -> int:
    """Full pipeline. Returns number of chunks upserted."""
    total = 0
    for path, source in _iter_corpus(limit):
        fm, body = parse_md(path.read_text(encoding="utf-8"))
        chunks = build_chunks(fm, body, source)
        if not chunks:
            continue
        vectors = embedder.encode([c.text for c in chunks])
        store.upsert(chunks, vectors)
        if writeback:
            write_tags(path, chunks[0].vuln_class)
        total += len(chunks)
    return total


def tag_only(limit: int | None = None) -> int:
    """Re-run the tagger and write tags back to frontmatter. No embedding."""
    count = 0
    for path, source in _iter_corpus(limit):
        fm, body = parse_md(path.read_text(encoding="utf-8"))
        meta = meta_from_frontmatter(fm, source)
        classes, _ = tag_document(
            meta["title"], body, meta["severity"], meta["cvss"], meta["impact_vector"])
        write_tags(path, classes)
        count += 1
    return count
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest amaterasu/rag/tests/test_ingest.py -v`
Expected: PASS (6 passed)

- [ ] **Step 5: Commit**

```bash
git add amaterasu/rag/ingest.py amaterasu/rag/tests/test_ingest.py
git commit -m "feat(rag): corpus ingest pipeline + tag writeback"
```

---

### Task 7: `query.py` — embed query + filter + impact re-rank

**Files:**
- Create: `amaterasu/rag/query.py`
- Test: `amaterasu/rag/tests/test_query.py`

- [ ] **Step 1: Write the failing tests**

Create `amaterasu/rag/tests/test_query.py`:

```python
from amaterasu.rag.query import query, build_where, Hit


class _FakeEmbedder:
    def encode(self, texts):
        return [[0.0, 0.0, 1.0] for _ in texts]


class _FakeStore:
    """Returns canned candidates regardless of vector; records the where passed."""
    def __init__(self, candidates):
        self.candidates = candidates
        self.last_where = "UNSET"

    def query(self, vector, where, k):
        self.last_where = where
        return self.candidates[:k]


def _cand(doc_id, distance, tier, classes="", source="watchstack",
          severity="HIGH", url="http://u", title="T", heading=""):
    return {
        "document": f"snippet for {doc_id}",
        "distance": distance,
        "meta": {
            "doc_id": doc_id, "source": source, "url": url, "title": title,
            "impact_tier": tier, "vuln_class": classes, "heading": heading,
            "severity": severity,
        },
    }


def test_impact_tier_reranks_above_similar_match():
    # A: higher similarity (lower distance) but low impact (tier 3)
    # B: slightly lower similarity but RCE (tier 0)
    cands = [_cand("A", 0.20, 3), _cand("B", 0.22, 0)]
    store = _FakeStore(cands)
    hits = query("blind ssrf", k=2, embedder=_FakeEmbedder(), store=store)
    # sim_A = 0.80, final_A = 0.80 - 3*0.05 = 0.65
    # sim_B = 0.78, final_B = 0.78 - 0*0.05 = 0.78  -> B first
    assert hits[0].ref == "B"
    assert hits[1].ref == "A"
    assert isinstance(hits[0], Hit)


def test_hit_fields_populated():
    store = _FakeStore([_cand("CVE-1", 0.1, 0, classes="rce,ssrf",
                              url="http://w/CVE-1", title="Doctreat")])
    hit = query("x", k=1, embedder=_FakeEmbedder(), store=store)[0]
    assert hit.title == "Doctreat"
    assert hit.source == "watchstack"
    assert hit.ref == "CVE-1"
    assert hit.impact_tier == 0
    assert hit.vuln_class == ["rce", "ssrf"]
    assert hit.snippet.startswith("snippet for")
    assert hit.score > 0


def test_build_where_combines_filters():
    w = build_where(impact="rce", severity="CRITICAL", min_year=2024, source="watchstack")
    assert {"vc_rce": True} in w["$and"]
    assert {"severity": "CRITICAL"} in w["$and"]
    assert {"year": {"$gte": 2024}} in w["$and"]
    assert {"source": "watchstack"} in w["$and"]


def test_build_where_single_filter_not_wrapped():
    assert build_where(impact="ssrf", severity=None, min_year=None, source=None) == {"vc_ssrf": True}


def test_build_where_none_when_no_filters():
    assert build_where(None, None, None, None) is None


def test_query_passes_where_to_store():
    store = _FakeStore([_cand("A", 0.1, 0)])
    query("x", k=1, impact="rce", embedder=_FakeEmbedder(), store=store)
    assert store.last_where == {"vc_rce": True}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m pytest amaterasu/rag/tests/test_query.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'amaterasu.rag.query'`

- [ ] **Step 3: Write `query.py`**

Create `amaterasu/rag/query.py`:

```python
"""Query core: embed -> Chroma filter -> impact-aware re-rank."""
from __future__ import annotations

from dataclasses import dataclass

from amaterasu.rag.config import OVERFETCH, QUERY_PREFIX, RANK_WEIGHT


@dataclass
class Hit:
    title: str
    source: str
    ref: str            # cve_id for watchstack, url for bbd
    severity: str | None
    impact_tier: int
    vuln_class: list[str]
    heading: str
    snippet: str
    score: float


def build_where(impact: str | None, severity: str | None,
                min_year: int | None, source: str | None) -> dict | None:
    conds: list[dict] = []
    if source:
        conds.append({"source": source})
    if severity:
        conds.append({"severity": severity})
    if min_year:
        conds.append({"year": {"$gte": min_year}})
    if impact:
        conds.append({f"vc_{impact.replace('-', '_')}": True})
    if not conds:
        return None
    if len(conds) == 1:
        return conds[0]
    return {"$and": conds}


def _to_hit(cand: dict, weight: float) -> Hit:
    meta = cand["meta"]
    sim = 1.0 - float(cand["distance"])
    tier = int(meta.get("impact_tier", 3))
    classes = [c for c in meta.get("vuln_class", "").split(",") if c]
    ref = meta.get("doc_id") if meta.get("source") == "watchstack" else meta.get("url")
    return Hit(
        title=meta.get("title", ""),
        source=meta.get("source", ""),
        ref=ref or meta.get("doc_id", ""),
        severity=meta.get("severity"),
        impact_tier=tier,
        vuln_class=classes,
        heading=meta.get("heading", ""),
        snippet=cand["document"],
        score=sim - tier * weight,
    )


def query(text: str, k: int = 8, impact: str | None = None,
          severity: str | None = None, min_year: int | None = None,
          source: str | None = None, *, embedder, store,
          weight: float = RANK_WEIGHT, overfetch: int = OVERFETCH) -> list[Hit]:
    qvec = embedder.encode([QUERY_PREFIX + text])[0]
    where = build_where(impact, severity, min_year, source)
    candidates = store.query(qvec, where, k * overfetch)
    hits = [_to_hit(c, weight) for c in candidates]
    hits.sort(key=lambda h: h.score, reverse=True)
    return hits[:k]
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest amaterasu/rag/tests/test_query.py -v`
Expected: PASS (6 passed)

- [ ] **Step 5: Commit**

```bash
git add amaterasu/rag/query.py amaterasu/rag/tests/test_query.py
git commit -m "feat(rag): query core with impact-aware re-ranking"
```

---

### Task 8: `build.py` — CLI (ingest / reindex / tag-only / query)

**Files:**
- Create: `amaterasu/rag/build.py`
- Test: `amaterasu/rag/tests/test_build.py`

- [ ] **Step 1: Write the failing test (parser wiring, no heavy deps)**

Create `amaterasu/rag/tests/test_build.py`:

```python
from amaterasu.rag.build import build_parser


def test_parser_ingest_defaults():
    args = build_parser().parse_args(["ingest"])
    assert args.command == "ingest"
    assert args.limit is None


def test_parser_query_with_filters():
    args = build_parser().parse_args(
        ["query", "blind ssrf", "--impact", "rce", "--k", "5", "--min-year", "2024"])
    assert args.command == "query"
    assert args.text == "blind ssrf"
    assert args.impact == "rce"
    assert args.k == 5
    assert args.min_year == 2024


def test_parser_tag_only_and_reindex():
    assert build_parser().parse_args(["tag-only"]).command == "tag-only"
    assert build_parser().parse_args(["reindex"]).command == "reindex"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m pytest amaterasu/rag/tests/test_build.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'amaterasu.rag.build'`

- [ ] **Step 3: Write `build.py`**

Create `amaterasu/rag/build.py`:

```python
"""CLI for building/querying the amaterasu RAG index."""
from __future__ import annotations

import argparse


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="amaterasu.rag.build",
        description="Build and query the amaterasu RAG index.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_ing = sub.add_parser("ingest", help="Chunk+tag+embed+store both corpora.")
    p_ing.add_argument("--limit", type=int, default=None)

    p_re = sub.add_parser("reindex", help="Drop the collection, then full ingest.")
    p_re.add_argument("--limit", type=int, default=None)

    sub.add_parser("tag-only", help="Re-run tagger, write tags:[] back to .md (no embed).") \
       .add_argument("--limit", type=int, default=None)

    p_q = sub.add_parser("query", help="Debug query (same path as MCP rag_search).")
    p_q.add_argument("text")
    p_q.add_argument("--k", type=int, default=8)
    p_q.add_argument("--impact", default=None)
    p_q.add_argument("--severity", default=None)
    p_q.add_argument("--min-year", dest="min_year", type=int, default=None)
    p_q.add_argument("--source", default=None)
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)

    # Heavy imports are deferred so `--help` and parser tests stay light.
    if args.command == "tag-only":
        from amaterasu.rag.ingest import tag_only
        n = tag_only(limit=args.limit)
        print(f"Re-tagged {n} docs (frontmatter tags: updated).")
        return

    from amaterasu.rag.embed import Embedder
    from amaterasu.rag.store import Store

    if args.command in ("ingest", "reindex"):
        from amaterasu.rag.ingest import ingest_corpus
        store = Store()
        if args.command == "reindex":
            store.reset()
        n = ingest_corpus(Embedder(), store, limit=args.limit)
        print(f"Ingested {n} chunks. Index: {store.stats()['chunks']} total.")
        return

    if args.command == "query":
        from amaterasu.rag.query import query
        hits = query(args.text, k=args.k, impact=args.impact,
                     severity=args.severity, min_year=args.min_year,
                     source=args.source, embedder=Embedder(), store=Store())
        for h in hits:
            print(f"[{h.score:.3f}] t{h.impact_tier} {h.source} {h.ref}")
            print(f"    {h.title}  {h.vuln_class}")
            print(f"    {h.snippet[:160].strip()}...")


if __name__ == "__main__":
    main()
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python -m pytest amaterasu/rag/tests/test_build.py -v`
Expected: PASS (3 passed)

- [ ] **Step 5: Verify `--help` works without heavy deps loaded**

Run: `python -m amaterasu.rag.build --help`
Expected: usage text listing `ingest`, `reindex`, `tag-only`, `query` (no import errors)

- [ ] **Step 6: Commit**

```bash
git add amaterasu/rag/build.py amaterasu/rag/tests/test_build.py
git commit -m "feat(rag): build CLI (ingest/reindex/tag-only/query)"
```

---

### Task 9: `mcp_server.py` — MCP `rag_search` + `rag_stats`

**Files:**
- Create: `amaterasu/rag/mcp_server.py`
- Test: `amaterasu/rag/tests/test_mcp_server.py`

- [ ] **Step 1: Write the failing test (inject fakes into the core handlers)**

Create `amaterasu/rag/tests/test_mcp_server.py`:

```python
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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m pytest amaterasu/rag/tests/test_mcp_server.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'amaterasu.rag.mcp_server'`

- [ ] **Step 3: Write `mcp_server.py`**

Create `amaterasu/rag/mcp_server.py`:

```python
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
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python -m pytest amaterasu/rag/tests/test_mcp_server.py -v`
Expected: PASS (3 passed)

> If `registered_tool_names()` raises because the installed FastMCP version exposes tools differently (e.g. `mcp._tool_manager.list_tools()` synchronously), adjust that one helper to the installed API — the test asserts the two names are present regardless of how they are listed. Do not change the tool definitions.

- [ ] **Step 5: Commit**

```bash
git add amaterasu/rag/mcp_server.py amaterasu/rag/tests/test_mcp_server.py
git commit -m "feat(rag): MCP server with rag_search + rag_stats tools"
```

---

### Task 10: Full suite, live smoke, README

**Files:**
- Create: `amaterasu/rag/README.md`
- Test: full suite run

- [ ] **Step 1: Run the entire RAG test suite**

Run: `python -m pytest amaterasu/rag/tests/ -v`
Expected: PASS (all tests across the 8 test files green)

- [ ] **Step 2: Install deps and run a live smoke ingest (opt-in, needs network for model download once)**

Run:
```bash
python3 -m pip install -r amaterasu/requirements.txt
python -m amaterasu.rag.build ingest --limit 5
```
Expected: prints `Ingested N chunks. Index: N total.` (N ≥ 5). Downloads the ~120MB bge-small model on first run. Creates `amaterasu/rag/chroma/`.

- [ ] **Step 3: Live smoke query**

Run: `python -m amaterasu.rag.build query "remote code execution" --k 3`
Expected: up to 3 result lines, each `[score] tTIER source ref` followed by title + snippet. Lower-tier (higher-impact) results should rank near the top.

- [ ] **Step 4: Write `README.md`**

Create `amaterasu/rag/README.md`:

```markdown
# amaterasu RAG layer (sub-project C)

Impact-first retrieval over the bbd writeup + watchstack CVE corpora.

## Build the index

    python3 -m pip install -r amaterasu/requirements.txt
    python -m amaterasu.rag.build ingest        # chunk+tag+embed+store both corpora
    python -m amaterasu.rag.build reindex        # drop + rebuild
    python -m amaterasu.rag.build tag-only       # only rewrite tags:[] in frontmatter

## Query

    python -m amaterasu.rag.build query "blind ssrf to file read" --impact rce --k 8

Filters: `--impact <vuln-class>`, `--severity CRITICAL|HIGH`, `--min-year 2024`,
`--source bbd|watchstack`.

## MCP

`amaterasu/rag/mcp_server.py` exposes `rag_search` and `rag_stats`. Run with
`python -m amaterasu.rag.mcp_server`. Future sub-project A (Arsenal agent) calls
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
```

- [ ] **Step 5: Commit**

```bash
git add amaterasu/rag/README.md
git commit -m "docs(rag): README for the amaterasu RAG layer"
```

---

## Final note for the executor

After all tasks: dispatch a final whole-implementation code review, then use
superpowers:finishing-a-development-branch. The Chroma index
(`amaterasu/rag/chroma/`) is intentionally gitignored — it is a build artifact
rebuilt by `python -m amaterasu.rag.build ingest`. The bbd/watchstack corpora
under `amaterasu/knowledge-base/*/posts/` are also gitignored (set in
sub-projects B/B2); the RAG layer reads them as local input.
