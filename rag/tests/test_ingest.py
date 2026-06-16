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
