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
