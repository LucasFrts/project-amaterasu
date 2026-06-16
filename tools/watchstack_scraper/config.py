"""Constants for the watchstack_scraper."""
from __future__ import annotations

from pathlib import Path

# --- Source ---
BASE_URL = "https://watchstack.io"
LISTING_PATH = "/intel/poc-search"           # ?page=N&q=&ai=false
DETAIL_PATH = "/intel/cve"                    # /intel/cve/<CVE-ID>
PAGE_SIZE = 22                                # cards per listing page (approx)
PLACEHOLDER_CVE = "CVE-2024-1234"             # searchbox example, never a result

# --- Filter (client-side) ---
SEVERITIES = {"CRITICAL", "HIGH"}
YEARS = {2024, 2025, 2026}

# --- Output paths (relative to workspace root) ---
KB_DIR = Path("amaterasu/knowledge-base/watchstack-cve")
POSTS_DIR = KB_DIR / "posts"
INDEX_PATH = KB_DIR / "_index.json"
FAILURES_PATH = KB_DIR / "_failures.jsonl"

# --- Politeness (single host: global limiter, not per-domain) ---
HTTP_TIMEOUT = 20.0
CONCURRENCY = 4               # parallel detail fetches
MIN_INTERVAL = 0.25          # min seconds between any two requests (global)
MAX_PAGE_SAFETY = 1600       # hard cap on listing pages (≈31,319 / 22 + margin)
USER_AGENT = "amaterasu-watchstack-scraper/1.0 (+research; respects rate limits)"
