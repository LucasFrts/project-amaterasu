"""Constants for the bbd_scraper."""
from __future__ import annotations

from pathlib import Path

# --- Supabase (public anon key, shipped in the bugbountydaily site bundle) ---
# If this key rotates, re-extract it from the homepage importmap entry
# `@/lib/supabase` (a base64 data: URL). See spec §12.
SUPABASE_URL = "https://pyqacwkytiyzciltgsal.supabase.co"
SUPABASE_ANON_KEY = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6InB5cWFjd2t5dGl5emNpbHRnc2FsIiwicm9sZSI6"
    "ImFub24iLCJpYXQiOjE3NjE5NjAyMzUsImV4cCI6MjA3NzUzNjIzNX0."
    "CO0dZt-Vn_iSRtXbJK9lJsVVWZf_VSGywny_LOJVv5Y"
)
SUPABASE_TABLE = "links"
SUPABASE_PAGE_SIZE = 1000  # rows per REST request (Range header)

# --- Output paths (relative to workspace root) ---
KB_DIR = Path("amaterasu/knowledge-base/bugbountydaily")
POSTS_DIR = KB_DIR / "posts"
INDEX_PATH = KB_DIR / "_index.json"
FAILURES_PATH = KB_DIR / "_failures.jsonl"

# --- Extraction tuning ---
MIN_WORDS = 120          # below this, an extraction is "thin" and we escalate
HTTP_TIMEOUT = 20.0      # seconds per external fetch
CONCURRENCY = 5          # parallel external fetches
PER_DOMAIN_DELAY = 1.0   # min seconds between requests to the same domain
MAX_RETRIES = 2          # retries on 429/5xx/timeout
USER_AGENT = (
    "amaterasu-bbd-scraper/1.0 (+research; respects rate limits)"
)
