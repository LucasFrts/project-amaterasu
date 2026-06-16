"""Extract a post's external article as markdown.

Strategy: static fetch + trafilatura -> Playwright render + trafilatura ->
excerpt fallback. HTTP and browser access are injected for testability.
"""
from __future__ import annotations

from typing import Callable

import httpx
import trafilatura

from amaterasu.tools.bbd_scraper import config
from amaterasu.tools.bbd_scraper.models import (
    ExtractResult, ContentSource, ExtractedWith,
)

HtmlGetter = Callable[[str], str]


def word_count(text: str) -> int:
    return len(text.split())


def _to_markdown(html: str | None) -> str:
    if not html:
        return ""
    extracted = trafilatura.extract(
        html, output_format="markdown",
        include_links=True, include_tables=True,
    )
    return (extracted or "").strip()


def _default_http_get(url: str) -> str:
    with httpx.Client(headers={"User-Agent": config.USER_AGENT},
                      timeout=config.HTTP_TIMEOUT, follow_redirects=True) as c:
        resp = c.get(url)
        resp.raise_for_status()
        return resp.text


def _default_render_html(url: str) -> str:
    # Imported lazily so tests / static-only runs don't require Playwright.
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            page = browser.new_page(user_agent=config.USER_AGENT)
            page.goto(url, wait_until="networkidle",
                      timeout=int(config.HTTP_TIMEOUT * 1000))
            return page.content()
        finally:
            browser.close()


def _try(getter: HtmlGetter, url: str) -> str:
    try:
        return _to_markdown(getter(url))
    except Exception:
        return ""


def extract_article(
    url: str,
    excerpt: str,
    use_browser: bool = True,
    http_get: HtmlGetter = _default_http_get,
    render_html: HtmlGetter = _default_render_html,
) -> ExtractResult:
    # 1. static
    body = _try(http_get, url)
    if word_count(body) >= config.MIN_WORDS:
        return ExtractResult(body, ContentSource.FULL, ExtractedWith.STATIC,
                             word_count(body))

    # 2. playwright fallback
    if use_browser:
        body = _try(render_html, url)
        if word_count(body) >= config.MIN_WORDS:
            return ExtractResult(body, ContentSource.FULL,
                                 ExtractedWith.PLAYWRIGHT, word_count(body))

    # 3. excerpt fallback
    return ExtractResult(excerpt, ContentSource.EXCERPT, ExtractedWith.NONE,
                         word_count(excerpt))
