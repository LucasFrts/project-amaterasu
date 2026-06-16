from amaterasu.tools.bbd_scraper.models import (
    Post, ExtractResult, ContentSource, ExtractedWith,
)
from amaterasu.tools.bbd_scraper.render_md import slugify, render, filename_for


POST = Post(
    bbd_id=131,
    url="https://mbrancato.github.io/2021/12/28/rce-dataflow.html",
    title="Remote Code Execution in Google Cloud Dataflow",
    description="Earlier this year, I was debugging an error in Dataflow.",
    published="2021-12-28",
    added="2025-06-26",
)


def test_slugify_basic():
    assert slugify("Remote Code Execution in Google Cloud Dataflow") == \
        "remote-code-execution-in-google-cloud-dataflow"


def test_slugify_strips_symbols_and_collapses():
    assert slugify("XSS!! in   <Foo> & Bar??") == "xss-in-foo-bar"


def test_slugify_caps_length():
    out = slugify("word " * 40)
    assert len(out) <= 60
    assert not out.endswith("-")


def test_filename_for():
    assert filename_for(POST) == \
        "131-remote-code-execution-in-google-cloud-dataflow.md"


def test_render_full_article():
    result = ExtractResult(
        body="# Heading\n\nFull article body here with detail.",
        content_source=ContentSource.FULL,
        extracted_with=ExtractedWith.STATIC,
        word_count=1234,
    )
    md = render(POST, result, fetched_at="2026-06-16T12:00:00Z")
    assert md.startswith("---\n")
    assert "bbd_id: 131" in md
    assert 'title: "Remote Code Execution in Google Cloud Dataflow"' in md
    assert "source_url: https://mbrancato.github.io/2021/12/28/rce-dataflow.html" in md
    assert "source_domain: mbrancato.github.io" in md
    assert "published: 2021-12-28" in md
    assert "added: 2025-06-26" in md
    assert "content_source: full" in md
    assert "extracted_with: static" in md
    assert "word_count: 1234" in md
    assert "fetched_at: 2026-06-16T12:00:00Z" in md
    assert "tags: []" in md
    # body present after frontmatter
    assert md.rstrip().endswith("Full article body here with detail.")
    # exactly two frontmatter delimiters
    assert md.count("\n---\n") == 1


def test_render_escapes_quotes_in_title():
    post = Post(bbd_id=7, url="https://ex.com/a", title='Bug in "quoted" field',
               description="d", published=None, added=None)
    result = ExtractResult(body="body", content_source=ContentSource.FULL,
                           extracted_with=ExtractedWith.STATIC, word_count=10)
    md = render(post, result, fetched_at="2026-06-16T12:00:00Z")
    assert r'title: "Bug in \"quoted\" field"' in md
    assert "published: null" in md


def test_render_excerpt_fallback():
    result = ExtractResult(
        body="Earlier this year, I was debugging an error in Dataflow.",
        content_source=ContentSource.EXCERPT,
        extracted_with=ExtractedWith.NONE,
        word_count=9,
    )
    md = render(POST, result, fetched_at="2026-06-16T12:00:00Z")
    assert "content_source: excerpt" in md
    assert "extracted_with: none" in md
    assert md.rstrip().endswith("I was debugging an error in Dataflow.")


def test_slugify_empty_when_no_ascii_alnum():
    assert slugify("日本語タイトル") == "untitled"
    assert slugify("???") == "untitled"


def test_filename_for_falls_back_to_untitled():
    post = Post(bbd_id=131, url="https://x.com/a", title="日本語タイトル",
               description="d", published=None, added=None)
    assert filename_for(post) == "131-untitled.md"
