"""Program rules-of-engagement (ROE) HTTP header injection.

Some bug-bounty programs (e.g. Stripchat on HackerOne) MANDATE an identifying
header on every request: `HackerOne: <handle>`. The handle comes from
HACKERONE_HANDLE (repo-root .env, loaded into os.environ by config.load_env).
No handle set -> no header (empty), so programs that don't mandate one are
unaffected. This is a ROE-compliance layer, not a security gate.

NOTE: browser-originated requests (chrome-devtools-mcp anon crawl / assisted
capture) are NOT covered here — they need CDP Network.setExtraHTTPHeaders and are
handled/limited separately. Automated hunt traffic (arsenal tools + replay) is.
"""
from __future__ import annotations

import os

ROE_HEADER_NAME = "HackerOne"


def roe_handle() -> str:
    """The configured H1 handle (HACKERONE_HANDLE), stripped; "" if unset/blank."""
    return (os.environ.get("HACKERONE_HANDLE") or "").strip()


def roe_headers() -> dict:
    """`{"HackerOne": "<handle>"}` when a handle is set, else `{}`."""
    h = roe_handle()
    return {ROE_HEADER_NAME: h} if h else {}


def roe_header_args() -> list[str]:
    """Flat `"HackerOne: <handle>"` header line(s) for CLI tools (mirrors
    session.header_args); `[]` when no handle is set."""
    h = roe_handle()
    return [f"{ROE_HEADER_NAME}: {h}"] if h else []
