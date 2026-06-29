#!/usr/bin/env python3
# Approach referenced from Arsenal (GPL-3.0); implementation original (clean-room).
"""Client-side path traversal (CSPT) finder. Statically scans JS/HTML for
request builders (fetch/axios/XHR) whose URL is assembled from path-like input
(location.*, route params, template vars) — the precondition for CSPT.
Pure stdlib (regex); importable core + thin CLI."""
from __future__ import annotations

import argparse
import json
import re
import ssl
import urllib.request

# request sinks paired with a regex that requires dynamic path input nearby
_DYNAMIC = re.compile(r"(location\.|params\.|\$\{|\+\s*[a-zA-Z_$])")
_SINKS = {
    "fetch": re.compile(r"fetch\s*\(([^)]*)\)"),
    "axios": re.compile(r"axios\.(?:get|post|put|delete|request)\s*\(([^)]*)\)"),
    "xhr": re.compile(r"\.open\s*\(\s*['\"][A-Z]+['\"]\s*,([^)]*)\)"),
}


def find_cspt_sinks(js: str) -> list[dict]:
    hits: list[dict] = []
    for sink, rx in _SINKS.items():
        for m in rx.finditer(js):
            arg = m.group(1)
            if _DYNAMIC.search(arg) and ("/" in arg or "`" in arg or "path" in arg.lower()):
                hits.append({"sink": sink, "snippet": m.group(0)[:160]})
    return hits


def _fetch(url: str, timeout: float = 10.0) -> str:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"User-Agent": "amaterasu/cspt-finder"})
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
        return r.read().decode("utf-8", "replace")


def main() -> int:
    ap = argparse.ArgumentParser(description="Find CSPT sinks in a JS/HTML URL.")
    ap.add_argument("url", help="URL of a JS bundle or page to scan")
    a = ap.parse_args()
    hits = find_cspt_sinks(_fetch(a.url))
    print(json.dumps({"url": a.url, "candidate_sinks": hits}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
