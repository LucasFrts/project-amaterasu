"""CLI orchestrator for the watchstack_scraper (index / enrich)."""
from __future__ import annotations

import argparse
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from amaterasu.tools.watchstack_scraper import config
from amaterasu.tools.watchstack_scraper.fetch_index import fetch_index
from amaterasu.tools.watchstack_scraper.fetch_detail import fetch_detail
from amaterasu.tools.watchstack_scraper.models import CveRecord, DetailResult, ContentSource
from amaterasu.tools.watchstack_scraper.render_md import render, filename_for
from amaterasu.tools.watchstack_scraper.state import Manifest

DetailFetcher = Callable[[str], DetailResult]


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class RateLimiter:
    """Global min-interval limiter (single host)."""

    def __init__(self, min_interval: float):
        self.min_interval = min_interval
        self._last = 0.0
        self._lock = threading.Lock()

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            sleep_for = self.min_interval - (now - self._last)
            if sleep_for > 0:
                time.sleep(sleep_for)
            self._last = time.monotonic()


def enrich_one(rec: CveRecord, manifest: Manifest, posts_dir: Path,
               fetch: DetailFetcher, fetched_at: str) -> DetailResult:
    result = fetch(rec.detail_url)
    if result.content_source == ContentSource.DETAIL:
        posts_dir.mkdir(parents=True, exist_ok=True)
        (posts_dir / filename_for(rec)).write_text(
            render(rec, result, fetched_at), encoding="utf-8")
        manifest.record_enriched(rec.cve_id, file=filename_for(rec),
                                 word_count=result.word_count,
                                 fetched_at=fetched_at)
    else:
        manifest.log_failure(rec.cve_id, rec.detail_url, "detail_fetch_failed")
    return result


def _record_from_dict(d: dict) -> CveRecord:
    return CveRecord(
        cve_id=d["cve_id"], year=d["year"], title=d.get("title", ""),
        severity=d.get("severity", ""), cvss=d.get("cvss"),
        vendor=d.get("vendor"), product=d.get("product"),
        version_range=d.get("version_range"),
        impact_vector=d.get("impact_vector"),
        authentication=d.get("authentication"),
        exploit_links=d.get("exploit_links", []),
        detail_url=d.get("detail_url", ""),
    )


def run_index(limit: int | None = None, out_dir: Path | None = None) -> None:
    import httpx as _httpx
    from amaterasu.tools.watchstack_scraper.fetch_index import (
        _build_client, parse_listing, total_pages, matches,
    )
    from amaterasu.tools.watchstack_scraper.parse_card import split_cards

    kb_dir = out_dir or config.KB_DIR
    manifest = Manifest(kb_dir / "_index.json", kb_dir / "_failures.jsonl")
    print("Scanning watchstack listing...")

    total_matched = 0
    with _build_client() as client:
        first = client.get(config.LISTING_PATH, params={"page": 1, "q": "", "ai": "false"})
        first.raise_for_status()
        last = total_pages(first.text) or config.MAX_PAGE_SAFETY
        last = min(last, config.MAX_PAGE_SAFETY)
        if limit is not None:
            last = min(last, limit)

        def ingest_and_save(html: str, page: int) -> int:
            count = 0
            for rec in parse_listing(html):
                if matches(rec):
                    manifest.upsert_index(rec)
                    count += 1
            manifest.save()  # incremental save — Ctrl-C safe
            return count

        total_matched += ingest_and_save(first.text, 1)
        print(f"  page 1: {total_matched} matched")

        for page in range(2, last + 1):
            time.sleep(config.MIN_INTERVAL)  # polite inter-page delay
            delay = 2.0
            for attempt in range(6):
                resp = client.get(config.LISTING_PATH,
                                  params={"page": page, "q": "", "ai": "false"})
                if resp.status_code == 429:
                    print(f"  page {page}: 429 rate-limited, sleeping {delay:.0f}s")
                    time.sleep(delay)
                    delay = min(delay * 2, 120)
                    continue
                resp.raise_for_status()
                break
            else:
                print(f"  page {page}: gave up after 6 retries, stopping")
                break
            if not split_cards(resp.text):
                break
            total_matched += ingest_and_save(resp.text, page)
            print(f"  page {page}: {total_matched} matched")

    print(f"Indexed {total_matched} CRITICAL/HIGH 2024-2026 CVEs -> {manifest.index_path}")


def run_enrich(limit: int | None = None, concurrency: int = config.CONCURRENCY,
               out_dir: Path | None = None) -> None:
    kb_dir = out_dir or config.KB_DIR
    posts_dir = kb_dir / "posts"
    manifest = Manifest(kb_dir / "_index.json", kb_dir / "_failures.jsonl")

    pending = manifest.pending_enrich()
    if limit is not None:
        pending = pending[:limit]
    todo = [_record_from_dict(manifest.get(cid)) for cid in pending]
    print(f"{len(todo)} CVEs to enrich.")

    limiter = RateLimiter(config.MIN_INTERVAL)

    def fetch(url: str) -> DetailResult:
        limiter.wait()
        return fetch_detail(url)

    def work(rec: CveRecord) -> str:
        enrich_one(rec, manifest, posts_dir, fetch, _now_iso())
        manifest.save()
        return rec.cve_id

    done = 0
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = {pool.submit(work, r): r for r in todo}
        for fut in as_completed(futures):
            rec = futures[fut]
            try:
                fut.result()
                done += 1
                print(f"[{done}/{len(todo)}] {rec.cve_id}")
            except Exception as exc:
                print(f"[err] {rec.cve_id}: {exc}")
    manifest.save()
    print(f"Enriched {done}/{len(todo)}. Index: {manifest.index_path}")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="amaterasu.tools.watchstack_scraper.scrape",
        description="Scrape watchstack.io CVE/PoC index into a knowledge base.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_idx = sub.add_parser("index", help="Build/update the CVE matcher index.")
    p_idx.add_argument("--limit", type=int, default=None,
                       help="Cap listing pages scanned (dev runs).")
    p_idx.add_argument("--out", type=Path, default=None)

    p_enr = sub.add_parser("enrich", help="Fetch detail pages for matched CVEs.")
    p_enr.add_argument("--limit", type=int, default=None,
                       help="Cap CVEs enriched (dev runs).")
    p_enr.add_argument("--concurrency", type=int, default=config.CONCURRENCY)
    p_enr.add_argument("--out", type=Path, default=None)

    args = parser.parse_args(argv)
    if args.command == "index":
        run_index(limit=args.limit, out_dir=args.out)
    elif args.command == "enrich":
        run_enrich(limit=args.limit, concurrency=args.concurrency,
                   out_dir=args.out)


if __name__ == "__main__":
    main()
