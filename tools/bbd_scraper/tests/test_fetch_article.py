from amaterasu.tools.bbd_scraper.models import ContentSource, ExtractedWith
from amaterasu.tools.bbd_scraper.fetch_article import extract_article, word_count

RICH_HTML = (
    "<html><body><article>"
    + "<p>" + " ".join(["word"] * 200) + "</p>"
    + "</article></body></html>"
)
THIN_HTML = "<html><body><p>too short</p></body></html>"
EXCERPT = "This is the aggregator excerpt fallback text."


def test_word_count():
    assert word_count("one two three") == 3
    assert word_count("   ") == 0


def test_static_full_when_rich():
    res = extract_article(
        "https://ex.com/a", excerpt=EXCERPT, use_browser=True,
        http_get=lambda url: RICH_HTML,
        render_html=lambda url: (_ for _ in ()).throw(AssertionError("browser must not run")),
    )
    assert res.content_source == ContentSource.FULL
    assert res.extracted_with == ExtractedWith.STATIC
    assert res.word_count >= 120
    assert "word" in res.body


def test_playwright_when_static_thin():
    res = extract_article(
        "https://ex.com/b", excerpt=EXCERPT, use_browser=True,
        http_get=lambda url: THIN_HTML,
        render_html=lambda url: RICH_HTML,
    )
    assert res.content_source == ContentSource.FULL
    assert res.extracted_with == ExtractedWith.PLAYWRIGHT
    assert res.word_count >= 120


def test_excerpt_fallback_when_all_thin():
    res = extract_article(
        "https://ex.com/c", excerpt=EXCERPT, use_browser=True,
        http_get=lambda url: THIN_HTML,
        render_html=lambda url: THIN_HTML,
    )
    assert res.content_source == ContentSource.EXCERPT
    assert res.extracted_with == ExtractedWith.NONE
    assert res.body == EXCERPT


def test_no_browser_skips_render():
    res = extract_article(
        "https://ex.com/d", excerpt=EXCERPT, use_browser=False,
        http_get=lambda url: THIN_HTML,
        render_html=lambda url: (_ for _ in ()).throw(AssertionError("must not render")),
    )
    assert res.content_source == ContentSource.EXCERPT
    assert res.extracted_with == ExtractedWith.NONE


def test_http_error_falls_back_to_browser_then_excerpt():
    def boom(url):
        raise RuntimeError("HTTP 403")
    res = extract_article(
        "https://ex.com/e", excerpt=EXCERPT, use_browser=True,
        http_get=boom,
        render_html=lambda url: RICH_HTML,
    )
    assert res.content_source == ContentSource.FULL
    assert res.extracted_with == ExtractedWith.PLAYWRIGHT
