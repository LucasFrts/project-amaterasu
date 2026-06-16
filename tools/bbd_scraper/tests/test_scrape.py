from amaterasu.tools.bbd_scraper.models import (
    Post, ExtractResult, ContentSource, ExtractedWith,
)
from amaterasu.tools.bbd_scraper.state import Manifest
from amaterasu.tools.bbd_scraper.scrape import select_posts, process_post


def _post(bbd_id):
    return Post(bbd_id=bbd_id, url=f"https://ex.com/{bbd_id}", title=f"T{bbd_id}",
                description="excerpt text", published="2024-01-01", added="2024-02-01")


def test_select_posts_skips_full_and_honors_limit(tmp_path):
    m = Manifest(tmp_path / "_index.json", tmp_path / "_failures.jsonl")
    m.record(_post(1),
             ExtractResult("b", ContentSource.FULL, ExtractedWith.STATIC, 200),
             "1-t1.md", fetched_at="2026-06-16T00:00:00Z")
    posts = [_post(1), _post(2), _post(3)]
    # post 1 done -> dropped; limit 1 -> only first remaining
    selected = select_posts(posts, m, limit=1, refresh=False)
    assert [p.bbd_id for p in selected] == [2]


def test_select_posts_refresh_includes_all(tmp_path):
    m = Manifest(tmp_path / "_index.json", tmp_path / "_failures.jsonl")
    m.record(_post(1),
             ExtractResult("b", ContentSource.FULL, ExtractedWith.STATIC, 200),
             "1-t1.md", fetched_at="2026-06-16T00:00:00Z")
    posts = [_post(1), _post(2)]
    selected = select_posts(posts, m, limit=None, refresh=True)
    assert [p.bbd_id for p in selected] == [1, 2]


def test_process_post_writes_file_and_records(tmp_path):
    m = Manifest(tmp_path / "_index.json", tmp_path / "_failures.jsonl")
    posts_dir = tmp_path / "posts"
    post = _post(7)

    def fake_extract(url, excerpt):
        return ExtractResult("# Full\n\n" + "word " * 200,
                             ContentSource.FULL, ExtractedWith.STATIC, 200)

    process_post(post, m, posts_dir, extract=fake_extract,
                 fetched_at="2026-06-16T00:00:00Z")

    written = posts_dir / "7-t7.md"
    assert written.exists()
    assert "bbd_id: 7" in written.read_text()
    assert m.needs_fetch(post) is False


def test_process_post_excerpt_still_writes(tmp_path):
    m = Manifest(tmp_path / "_index.json", tmp_path / "_failures.jsonl")
    posts_dir = tmp_path / "posts"
    post = _post(8)

    def fake_extract(url, excerpt):
        return ExtractResult(excerpt, ContentSource.EXCERPT,
                             ExtractedWith.NONE, 2)

    process_post(post, m, posts_dir, extract=fake_extract,
                 fetched_at="2026-06-16T00:00:00Z")
    assert (posts_dir / "8-t8.md").exists()
    # excerpt => still needs fetch on next run
    assert m.needs_fetch(post) is True
