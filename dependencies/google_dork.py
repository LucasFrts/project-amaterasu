#!/usr/bin/env python3
"""Executable Google dorking over the Custom Search JSON API. Replaces the
arsenal/skills/google-dorks-catalog skill's text-only queries with a real,
budget-capped, scope-templated search — never scrapes Google directly (ToS-
fragile, CAPTCHA-prone through the rotating egress proxy)."""
from __future__ import annotations

import os
import sys
import urllib.parse
import urllib.request
import json
from pathlib import Path

_QUERIES_FILE = Path(__file__).resolve().parent / "dork_queries.txt"
_CSE_ENDPOINT = "https://www.googleapis.com/customsearch/v1"
_DEFAULT_BUDGET = 10


def _load_queries(apex: str) -> list[str]:
    if not _QUERIES_FILE.exists():
        return []
    templates = [ln.strip() for ln in _QUERIES_FILE.read_text(encoding="utf-8").splitlines()
                if ln.strip() and not ln.startswith("#")]
    return [t.format(apex) for t in templates]


def _cse_search(query: str, api_key: str, cx: str) -> list[str]:
    """One Custom Search call -> result URLs. Any HTTP/parse failure yields
    [] (fail-soft — one bad query never aborts the run)."""
    params = urllib.parse.urlencode({"key": api_key, "cx": cx, "q": query})
    url = f"{_CSE_ENDPOINT}?{params}"
    try:
        with urllib.request.urlopen(url, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception:
        return []
    items = data.get("items") or []
    return [it["link"] for it in items if isinstance(it, dict) and it.get("link")]


def main(argv: list[str]) -> None:
    if not argv:
        return
    apex = argv[0]
    api_key = os.environ.get("GOOGLE_CSE_API_KEY", "")
    cx = os.environ.get("GOOGLE_CSE_ID", "")
    if not api_key or not cx:
        return   # fail closed, silent — .env-optional pattern (see DEEPSEEK_API_KEY)
    budget = int(os.environ.get("GOOGLE_DORK_QUERY_BUDGET", _DEFAULT_BUDGET))
    queries = _load_queries(apex)[:budget]

    seen: set[str] = set()
    for q in queries:
        for url in _cse_search(q, api_key, cx):
            if url not in seen:
                seen.add(url)
                print(url)


if __name__ == "__main__":
    main(sys.argv[1:])
