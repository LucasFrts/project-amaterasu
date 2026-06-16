"""Pull all aggregator rows from Supabase REST into Post objects."""
from __future__ import annotations

import httpx

from amaterasu.tools.bbd_scraper import config
from amaterasu.tools.bbd_scraper.models import Post


def _iso_date(value: str | None) -> str | None:
    """Normalize an ISO timestamp to YYYY-MM-DD; pass through None."""
    if not value:
        return None
    return value[:10]


def _row_to_post(row: dict) -> Post:
    return Post(
        bbd_id=row["id"],
        url=row["url"],
        title=row["title"] or "",
        description=row["description"] or "",
        published=_iso_date(row.get("original_created_at")),
        added=_iso_date(row.get("created_at")),
    )


def _build_client() -> httpx.Client:
    return httpx.Client(
        base_url=config.SUPABASE_URL,
        headers={
            "apikey": config.SUPABASE_ANON_KEY,
            "Authorization": f"Bearer {config.SUPABASE_ANON_KEY}",
            "User-Agent": config.USER_AGENT,
        },
        timeout=config.HTTP_TIMEOUT,
    )


def fetch_posts(client: httpx.Client | None = None,
                page_size: int = config.SUPABASE_PAGE_SIZE) -> list[Post]:
    """Fetch every row of the `links` table, paginating via Range headers.

    `client` is injectable for testing; when None a real client is built.
    """
    owns_client = client is None
    if client is None:
        client = _build_client()

    posts: list[Post] = []
    try:
        start = 0
        while True:
            end = start + page_size - 1
            resp = client.get(
                f"/rest/v1/{config.SUPABASE_TABLE}",
                params={"select": "*", "order": "id.asc"},
                headers={"Range": f"{start}-{end}", "Prefer": "count=exact"},
            )
            resp.raise_for_status()
            rows = resp.json()
            posts.extend(_row_to_post(r) for r in rows)

            total = _parse_total(resp.headers.get("content-range"))
            if total is not None and len(posts) >= total:
                break
            if not rows or len(rows) < page_size:
                break
            start += page_size
    finally:
        if owns_client:
            client.close()
    return posts


def _parse_total(content_range: str | None) -> int | None:
    # format: "0-9/619"
    if not content_range or "/" not in content_range:
        return None
    tail = content_range.split("/")[-1]
    return int(tail) if tail.isdigit() else None
