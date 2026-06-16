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
