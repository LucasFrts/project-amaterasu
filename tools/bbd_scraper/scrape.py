"""CLI orchestrator for the bbd_scraper."""
from __future__ import annotations

import argparse
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse

from amaterasu.tools.bbd_scraper import config
from amaterasu.tools.bbd_scraper.fetch_index import fetch_posts
from amaterasu.tools.bbd_scraper.fetch_article import extract_article
from amaterasu.tools.bbd_scraper.models import Post, ExtractResult
from amaterasu.tools.bbd_scraper.render_md import render, filename_for
from amaterasu.tools.bbd_scraper.state import Manifest

Extractor = Callable[[str, str], ExtractResult]


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def select_posts(posts: list[Post], manifest: Manifest,
                 limit: int | None, refresh: bool) -> list[Post]:
    if refresh:
        chosen = list(posts)
    else:
        chosen = [p for p in posts if manifest.needs_fetch(p)]
    if limit is not None:
        chosen = chosen[:limit]
    return chosen


def process_post(post: Post, manifest: Manifest, posts_dir: Path,
                 extract: Extractor, fetched_at: str) -> ExtractResult:
    result = extract(post.url, post.description)
    posts_dir.mkdir(parents=True, exist_ok=True)
    fname = filename_for(post)
    (posts_dir / fname).write_text(
        render(post, result, fetched_at), encoding="utf-8"
    )
    manifest.record(post, result, fname, fetched_at=fetched_at)
    return result


class _DomainThrottle:
    """Ensures at least PER_DOMAIN_DELAY seconds between hits to one domain.

    Uses a per-domain lock so requests to different domains never block
    each other; only same-domain requests are serialized by the delay.
    """

    def __init__(self, delay: float):
        self.delay = delay
        self._last: dict[str, float] = {}
        self._locks: dict[str, threading.Lock] = {}
        self._guard = threading.Lock()

    def _domain_lock(self, domain: str) -> threading.Lock:
        with self._guard:
            if domain not in self._locks:
                self._locks[domain] = threading.Lock()
            return self._locks[domain]

    def wait(self, url: str) -> None:
        domain = urlparse(url).netloc
        lock = self._domain_lock(domain)
        with lock:
            now = time.monotonic()
            last = self._last.get(domain, 0.0)
            sleep_for = self.delay - (now - last)
            if sleep_for > 0:
                time.sleep(sleep_for)
            self._last[domain] = time.monotonic()


def run(limit: int | None = None, refresh: bool = False,
        use_browser: bool = True, concurrency: int = config.CONCURRENCY,
        out_dir: Path | None = None) -> None:
    kb_dir = out_dir or config.KB_DIR
    posts_dir = kb_dir / "posts"
    manifest = Manifest(kb_dir / "_index.json", kb_dir / "_failures.jsonl")

    print("Fetching post index from Supabase...")
    posts = fetch_posts()
    todo = select_posts(posts, manifest, limit, refresh)
    print(f"{len(posts)} total posts; {len(todo)} to fetch.")

    throttle = _DomainThrottle(config.PER_DOMAIN_DELAY)

    def extract(url: str, excerpt: str) -> ExtractResult:
        # extract_article handles its own errors (static -> browser -> excerpt),
        # so transient failures degrade gracefully without raising.
        throttle.wait(url)
        return extract_article(url, excerpt, use_browser=use_browser)

    def work(post: Post) -> int:
        result = process_post(post, manifest, posts_dir, extract, _now_iso())
        manifest.save()  # Manifest is internally thread-safe; incremental, Ctrl-C safe
        return post.bbd_id

    done = 0
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = {pool.submit(work, p): p for p in todo}
        for fut in as_completed(futures):
            post = futures[fut]
            try:
                fut.result()
                done += 1
                print(f"[{done}/{len(todo)}] ok  {post.bbd_id} {post.url}")
            except Exception as exc:
                print(f"[err] {post.bbd_id} {post.url}: {exc}")

    manifest.save()
    print(f"Done. {done}/{len(todo)} fetched. Index: {manifest.index_path}")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="amaterasu.tools.bbd_scraper.scrape",
        description="Scrape bugbountydaily.com into a markdown knowledge base.",
    )
    parser.add_argument("--limit", type=int, default=None,
                        help="Process at most N posts (dev runs).")
    parser.add_argument("--refresh", action="store_true",
                        help="Re-fetch every post, overwriting existing files.")
    parser.add_argument("--no-browser", action="store_true",
                        help="Disable the Playwright fallback (static only).")
    parser.add_argument("--concurrency", type=int, default=config.CONCURRENCY,
                        help="Parallel external fetches.")
    parser.add_argument("--out", type=Path, default=None,
                        help="Override the knowledge-base output directory.")
    args = parser.parse_args(argv)

    run(limit=args.limit, refresh=args.refresh, use_browser=not args.no_browser,
        concurrency=args.concurrency, out_dir=args.out)


if __name__ == "__main__":
    main()
