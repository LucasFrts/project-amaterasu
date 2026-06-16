"""Paginate the watchstack listing, parse cards, apply the filter."""
from __future__ import annotations

import httpx

from amaterasu.tools.watchstack_scraper import config
from amaterasu.tools.watchstack_scraper.models import CveRecord
from amaterasu.tools.watchstack_scraper.parse_card import (
    split_cards, parse_card, total_pages,
)


def matches(rec: CveRecord) -> bool:
    return (
        rec.cve_id != config.PLACEHOLDER_CVE
        and rec.severity in config.SEVERITIES
        and rec.year in config.YEARS
    )


def _build_client() -> httpx.Client:
    return httpx.Client(
        base_url=config.BASE_URL,
        headers={"User-Agent": config.USER_AGENT},
        timeout=config.HTTP_TIMEOUT,
        follow_redirects=True,
    )


def parse_listing(page_html: str) -> list[CveRecord]:
    return [parse_card(c) for c in split_cards(page_html)]


def fetch_index(client: httpx.Client | None = None, limit: int | None = None,
                on_page=None) -> list[CveRecord]:
    """Scan all listing pages and return filtered, de-duplicated CveRecords.

    `on_page(page_no, kept_so_far)` is an optional progress callback.
    `limit` caps the number of pages scanned (dev runs).
    """
    owns = client is None
    if client is None:
        client = _build_client()

    seen: dict[str, CveRecord] = {}
    try:
        first = client.get(config.LISTING_PATH,
                           params={"page": 1, "q": "", "ai": "false"})
        first.raise_for_status()
        last = total_pages(first.text) or config.MAX_PAGE_SAFETY
        last = min(last, config.MAX_PAGE_SAFETY)
        if limit is not None:
            last = min(last, limit)

        def ingest(html: str) -> None:
            for rec in parse_listing(html):
                if matches(rec) and rec.cve_id not in seen:
                    seen[rec.cve_id] = rec

        ingest(first.text)
        if on_page:
            on_page(1, len(seen))
        for page in range(2, last + 1):
            resp = client.get(config.LISTING_PATH,
                              params={"page": page, "q": "", "ai": "false"})
            resp.raise_for_status()
            cards = split_cards(resp.text)
            if not cards:
                break
            ingest(resp.text)
            if on_page:
                on_page(page, len(seen))
    finally:
        if owns:
            client.close()
    return list(seen.values())
