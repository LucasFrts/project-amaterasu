"""Fetch a CVE detail page and extract it to markdown (static only)."""
from __future__ import annotations

from typing import Callable

import httpx
import trafilatura

from amaterasu.tools.watchstack_scraper import config
from amaterasu.tools.watchstack_scraper.models import DetailResult, ContentSource

HtmlGetter = Callable[[str], str]


def word_count(text: str) -> int:
    return len(text.split())


def _default_http_get(url: str) -> str:
    with httpx.Client(headers={"User-Agent": config.USER_AGENT},
                      timeout=config.HTTP_TIMEOUT, follow_redirects=True) as c:
        resp = c.get(url)
        resp.raise_for_status()
        return resp.text


def _to_markdown(html: str | None) -> str:
    if not html:
        return ""
    extracted = trafilatura.extract(
        html, output_format="markdown",
        include_links=True, include_tables=True,
    )
    return (extracted or "").strip()


def fetch_detail(url: str, http_get: HtmlGetter = _default_http_get) -> DetailResult:
    try:
        body = _to_markdown(http_get(url))
    except Exception:
        body = ""
    if body:
        return DetailResult(body, ContentSource.DETAIL, word_count(body))
    return DetailResult("", ContentSource.INDEX_ONLY, 0)
