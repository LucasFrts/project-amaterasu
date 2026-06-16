import json

from amaterasu.tools.bbd_scraper.models import (
    Post, ExtractResult, ContentSource, ExtractedWith,
)
from amaterasu.tools.bbd_scraper.state import Manifest


def _post(bbd_id=1):
    return Post(bbd_id=bbd_id, url=f"https://ex.com/{bbd_id}", title=f"T{bbd_id}",
                description="d", published="2024-01-01", added="2024-02-01")


def _full():
    return ExtractResult(body="b", content_source=ContentSource.FULL,
                         extracted_with=ExtractedWith.STATIC, word_count=200)


def _excerpt():
    return ExtractResult(body="d", content_source=ContentSource.EXCERPT,
                         extracted_with=ExtractedWith.NONE, word_count=1)


def test_new_manifest_needs_fetch(tmp_path):
    m = Manifest(tmp_path / "_index.json", tmp_path / "_failures.jsonl")
    assert m.needs_fetch(_post(1)) is True


def test_full_record_skipped(tmp_path):
    m = Manifest(tmp_path / "_index.json", tmp_path / "_failures.jsonl")
    m.record(_post(1), _full(), "1-t1.md", fetched_at="2026-06-16T00:00:00Z")
    assert m.needs_fetch(_post(1)) is False


def test_excerpt_record_is_retried(tmp_path):
    m = Manifest(tmp_path / "_index.json", tmp_path / "_failures.jsonl")
    m.record(_post(1), _excerpt(), "1-t1.md", fetched_at="2026-06-16T00:00:00Z")
    assert m.needs_fetch(_post(1)) is True


def test_record_persists_and_reloads(tmp_path):
    idx = tmp_path / "_index.json"
    m = Manifest(idx, tmp_path / "_failures.jsonl")
    m.record(_post(5), _full(), "5-t5.md", fetched_at="2026-06-16T00:00:00Z")
    m.save()

    reloaded = Manifest(idx, tmp_path / "_failures.jsonl")
    assert reloaded.needs_fetch(_post(5)) is False
    rec = reloaded.get(5)
    assert rec["file"] == "5-t5.md"
    assert rec["content_source"] == "full"
    assert rec["word_count"] == 200
    assert rec["source_domain"] == "ex.com"


def test_excerpt_record_logs_failure(tmp_path):
    failures = tmp_path / "_failures.jsonl"
    m = Manifest(tmp_path / "_index.json", failures)
    m.record(_post(9), _excerpt(), "9-t9.md", fetched_at="2026-06-16T00:00:00Z",
             reason="thin_content")
    lines = failures.read_text().strip().splitlines()
    assert len(lines) == 1
    entry = json.loads(lines[0])
    assert entry["bbd_id"] == 9
    assert entry["reason"] == "thin_content"
    assert entry["url"] == "https://ex.com/9"
