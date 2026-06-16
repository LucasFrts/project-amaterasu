from amaterasu.rag.ingest import (
    parse_md, meta_from_frontmatter, build_chunks, write_tags,
    ingest_corpus, tag_only,
)
from amaterasu.rag import ingest as ingest_mod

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


class _FakeEmbedder:
    def encode(self, texts):
        return [[0.0, 0.0, 1.0] for _ in texts]


class _FakeStore:
    def __init__(self):
        self.upserted = 0

    def upsert(self, chunks, vectors):
        self.upserted += len(chunks)


def test_ingest_corpus_skips_malformed_doc(tmp_path, monkeypatch, capsys):
    # one good watchstack doc + one doc with no frontmatter at all
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "good.md").write_text(WS_DOC)
    (ws / "bad.md").write_text("no frontmatter here, just text")
    monkeypatch.setattr(ingest_mod, "WS_POSTS", ws)
    monkeypatch.setattr(ingest_mod, "BBD_POSTS", tmp_path / "missing")
    monkeypatch.setattr(ingest_mod, "ARSENAL_SKILLS", tmp_path / "missing")
    monkeypatch.setattr(ingest_mod, "TOOL_CARDS", tmp_path / "missing")

    store = _FakeStore()
    total = ingest_corpus(_FakeEmbedder(), store, writeback=False)

    assert total > 0                       # good doc ingested
    assert store.upserted == total
    assert "skip" in capsys.readouterr().err  # bad doc reported, run not aborted


def test_tag_only_skips_doc_missing_required_key(tmp_path, monkeypatch, capsys):
    # frontmatter present but missing bbd_id -> KeyError in meta_from_frontmatter
    bbd = tmp_path / "bbd"
    bbd.mkdir()
    (bbd / "good.md").write_text(BBD_DOC)
    (bbd / "bad.md").write_text("---\ntitle: \"x\"\n---\n\nbody")
    monkeypatch.setattr(ingest_mod, "BBD_POSTS", bbd)
    monkeypatch.setattr(ingest_mod, "WS_POSTS", tmp_path / "missing")
    monkeypatch.setattr(ingest_mod, "ARSENAL_SKILLS", tmp_path / "missing")
    monkeypatch.setattr(ingest_mod, "TOOL_CARDS", tmp_path / "missing")

    count = tag_only()

    assert count == 1                      # only the good doc tagged
    assert "skip" in capsys.readouterr().err


ARSENAL_DOC = '''---
name: ssrf-hunting
description: "Hunt SSRF to internal metadata and RCE."
capability_id: ssrf-hunting
doc_id: ssrf-hunting
category: web
vuln_class: ssrf
impact_tier: 0
decision: merge
canonical: bughunter/hunt-ssrf
sources:
  - bughunter/hunt-ssrf
tags: [ssrf]
---

## Crown Jewels
Cloud metadata SSRF, gopher-to-Redis RCE.'''


def test_meta_from_arsenal_frontmatter():
    fm, _ = parse_md(ARSENAL_DOC)
    m = meta_from_frontmatter(fm, "arsenal")
    assert m["source"] == "arsenal"
    assert m["doc_id"] == "ssrf-hunting"
    assert m["title"] == "ssrf-hunting"
    assert m["severity"] is None


def test_arsenal_build_chunks_honors_frontmatter_impact_tier():
    fm, body = parse_md(ARSENAL_DOC)
    chunks = build_chunks(fm, body, "arsenal")
    assert chunks
    assert all(c.impact_tier == 0 for c in chunks)
    assert chunks[0].source == "arsenal"


def test_bbd_build_chunks_still_infers_tier():
    fm, body = parse_md(BBD_DOC)
    chunks = build_chunks(fm, body, "bbd")
    assert chunks[0].impact_tier == 2   # ssrf body, no severity -> inferred tier 2


TOOL_DOC = '''---
name: nuclei
doc_id: tool-nuclei
category: vuln-scan
safety: passive
scope_required: true
impact_tier: 2
tags: []
---

nuclei — vuln-scan tool.

**When to use:** after recon to flag known CVEs.'''


def test_meta_from_tool_frontmatter():
    fm, _ = parse_md(TOOL_DOC)
    m = meta_from_frontmatter(fm, "tool")
    assert m["source"] == "tool"
    assert m["doc_id"] == "tool-nuclei"
    assert m["title"] == "nuclei"


def test_tool_build_chunks_honors_impact_tier():
    fm, body = parse_md(TOOL_DOC)
    chunks = build_chunks(fm, body, "tool")
    assert chunks and all(c.impact_tier == 2 for c in chunks)
    assert chunks[0].source == "tool"
