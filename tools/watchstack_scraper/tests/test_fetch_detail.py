from amaterasu.tools.watchstack_scraper.models import ContentSource
from amaterasu.tools.watchstack_scraper.fetch_detail import (
    fetch_detail, word_count,
)

RICH = "<html><body><article><p>" + " ".join(["word"] * 60) + "</p></article></body></html>"


def test_word_count():
    assert word_count("a b c") == 3
    assert word_count("  ") == 0


def test_fetch_detail_success():
    res = fetch_detail("https://watchstack.io/intel/cve/CVE-2025-1001",
                       http_get=lambda url: RICH)
    assert res.content_source == ContentSource.DETAIL
    assert res.word_count >= 1
    assert "word" in res.body


def test_fetch_detail_failure_returns_index_only():
    def boom(url):
        raise RuntimeError("HTTP 500")
    res = fetch_detail("https://watchstack.io/intel/cve/CVE-2025-1002",
                       http_get=boom)
    assert res.content_source == ContentSource.INDEX_ONLY
    assert res.body == ""
    assert res.word_count == 0
