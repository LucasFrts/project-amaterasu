"""Parse corpus .md -> chunk -> tag -> stamp -> (embed+store). Tag writeback."""
from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

from amaterasu.rag.chunk import Chunk, chunk_document
from amaterasu.rag.config import (ARSENAL_SKILLS, BBD_POSTS, TECHNIQUE_KB,
                                  TOOL_CARDS, WS_POSTS)
from amaterasu.rag.tag import tag_document

_FRONTMATTER_RE = re.compile(r"^---\n(.*?)\n---\n(.*)$", re.S)


# Characters rejected by PyYAML SafeLoader: C0 controls (except tab/LF/CR),
# DEL, and C1 controls (\x80-\x9f).
_YAML_UNSAFE_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\x80-\x9f]")


def parse_md(text: str) -> tuple[dict, str]:
    m = _FRONTMATTER_RE.match(text)
    if not m:
        raise ValueError("no YAML frontmatter found")
    # Strip characters that PyYAML SafeLoader rejects.
    fm_raw = _YAML_UNSAFE_RE.sub("", m.group(1))
    return yaml.safe_load(fm_raw) or {}, m.group(2)


def meta_from_frontmatter(fm: dict, source: str) -> dict:
    if source == "arsenal":
        return {
            "source": "arsenal",
            "doc_id": fm.get("doc_id") or fm.get("capability_id", ""),
            "title": fm.get("name", ""),
            "url": "",
            "severity": None,
            "cvss": None,
            "year": None,
            "impact_vector": None,
        }
    if source == "tool":
        return {
            "source": "tool",
            "doc_id": fm.get("doc_id") or f"tool-{fm.get('name', '')}",
            "title": fm.get("name", ""),
            "url": "",
            "severity": None,
            "cvss": None,
            "year": None,
            "impact_vector": None,
        }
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
    if fm.get("impact_tier") is not None:
        tier = int(fm["impact_tier"])          # arsenal skills are pre-tiered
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
    """Yield (path, source) across all corpora."""
    seen = 0
    for posts, source, pattern in (
        (WS_POSTS, "watchstack", "*.md"),
        (BBD_POSTS, "bbd", "*.md"),
        (ARSENAL_SKILLS, "arsenal", "**/*.md"),
        (TOOL_CARDS, "tool", "*.md"),
    ):
        if not posts.exists():
            continue
        for path in sorted(posts.glob(pattern)):
            yield path, source
            seen += 1
            if limit is not None and seen >= limit:
                return


def technique_kb_chunks(root: Path | None = None) -> list[Chunk]:
    """Load the technique-kb YAML corpus into RAG chunks (source='technique-kb').

    One entry -> one chunk whose text carries injection points + payloads + the
    success oracle, tagged with the entry's canonical vuln_class. A malformed entry
    is skipped. Never raises on a missing corpus."""
    from amaterasu.agent import technique_kb as tkb
    root = root if root is not None else TECHNIQUE_KB
    out: list[Chunk] = []
    for e in tkb.load(root=root):
        vc = tkb.coerce_vuln_class(str(e.get("vuln_class") or ""))
        orc = e.get("oracle") or {}
        ipt = "; ".join(
            f"{ip.get('in', '?')}:{ip.get('field', '*')}"
            for ip in (e.get("injection_points") or []) if isinstance(ip, dict))
        text = (f"{e.get('title', '')}\n"
                f"vuln_class: {vc}\n"
                f"injection points: {ipt}\n"
                f"payloads: {' | '.join(str(p) for p in (e.get('payloads') or []))}\n"
                f"oracle ({orc.get('type', '?')}): {orc.get('signal', '')}")
        out.append(Chunk(
            id=f"technique-kb-{e.get('id', len(out))}",
            text=text, heading=str(e.get("title", "")), chunk_idx=0,
            source="technique-kb", doc_id=str(e.get("id", "")),
            title=str(e.get("title", "")), url="",
            vuln_class=[vc] if vc else [],
            impact_tier=1 if e.get("impact_class") else 3))
    return out


def _skip(path: Path, exc: Exception) -> None:
    """Report a doc skipped due to a malformed/incomplete frontmatter."""
    print(f"skip {path}: {type(exc).__name__}: {exc}", file=sys.stderr)


def ingest_corpus(embedder, store, limit: int | None = None,
                  writeback: bool = True) -> int:
    """Full pipeline. Returns number of chunks upserted.

    One malformed doc (bad/missing frontmatter) is skipped with a warning so a
    single bad file in the corpus never aborts the whole build.
    """
    total = 0
    for path, source in _iter_corpus(limit):
        try:
            fm, body = parse_md(path.read_text(encoding="utf-8"))
            chunks = build_chunks(fm, body, source)
        except (ValueError, KeyError) as exc:
            _skip(path, exc)
            continue
        if not chunks:
            continue
        vectors = embedder.encode([c.text for c in chunks])
        store.upsert(chunks, vectors)
        if writeback:
            write_tags(path, chunks[0].vuln_class)
        total += len(chunks)
    # technique-kb YAML corpus (no frontmatter writeback — it is authored YAML).
    tk_chunks = technique_kb_chunks()
    if tk_chunks and limit is None:
        store.upsert(tk_chunks, embedder.encode([c.text for c in tk_chunks]))
        total += len(tk_chunks)
    return total


def tag_only(limit: int | None = None) -> int:
    """Re-run the tagger and write tags back to frontmatter. No embedding.

    Malformed docs are skipped with a warning (see ingest_corpus).
    """
    count = 0
    for path, source in _iter_corpus(limit):
        try:
            fm, body = parse_md(path.read_text(encoding="utf-8"))
            meta = meta_from_frontmatter(fm, source)
            classes, _ = tag_document(
                meta["title"], body, meta["severity"], meta["cvss"], meta["impact_vector"])
        except (ValueError, KeyError) as exc:
            _skip(path, exc)
            continue
        write_tags(path, classes)
        count += 1
    return count
