import json

import httpx

from amaterasu.tools.bbd_scraper.fetch_index import fetch_posts


def _rows(start, count):
    return [
        {
            "id": i,
            "url": f"https://ex.com/{i}",
            "title": f"Title {i}",
            "description": f"Desc {i}",
            "original_created_at": "2021-12-28T06:00:00+00:00",
            "created_at": "2025-06-26T11:32:00+00:00",
        }
        for i in range(start, start + count)
    ]


def test_fetch_posts_single_page():
    total = 3

    def handler(request: httpx.Request) -> httpx.Response:
        rows = _rows(1, total)
        return httpx.Response(
            206, json=rows,
            headers={"content-range": f"0-{total - 1}/{total}"},
        )

    client = httpx.Client(transport=httpx.MockTransport(handler),
                          base_url="https://supabase.test")
    posts = fetch_posts(client=client, page_size=1000)
    assert len(posts) == 3
    assert posts[0].bbd_id == 1
    assert posts[0].url == "https://ex.com/1"
    assert posts[0].title == "Title 1"
    assert posts[0].description == "Desc 1"
    # dates normalized to YYYY-MM-DD
    assert posts[0].published == "2021-12-28"
    assert posts[0].added == "2025-06-26"


def test_fetch_posts_paginates():
    # 5 total rows, page_size 2 -> 3 requests (2,2,1)
    captured_ranges = []

    def handler(request: httpx.Request) -> httpx.Response:
        rng = request.headers["range"]  # e.g. "0-1"
        captured_ranges.append(rng)
        start = int(rng.split("-")[0])
        page = _rows(start + 1, 2)[: max(0, min(2, 5 - start))]
        return httpx.Response(
            206, json=page,
            headers={"content-range": f"{start}-{start + len(page) - 1}/5"},
        )

    client = httpx.Client(transport=httpx.MockTransport(handler),
                          base_url="https://supabase.test")
    posts = fetch_posts(client=client, page_size=2)
    assert [p.bbd_id for p in posts] == [1, 2, 3, 4, 5]
    assert captured_ranges == ["0-1", "2-3", "4-5"]


def test_fetch_posts_handles_null_dates():
    def handler(request: httpx.Request) -> httpx.Response:
        rows = [{
            "id": 1, "url": "https://ex.com/1", "title": "T", "description": "D",
            "original_created_at": None, "created_at": None,
        }]
        return httpx.Response(206, json=rows,
                              headers={"content-range": "0-0/1"})

    client = httpx.Client(transport=httpx.MockTransport(handler),
                          base_url="https://supabase.test")
    posts = fetch_posts(client=client, page_size=1000)
    assert posts[0].published is None
    assert posts[0].added is None
