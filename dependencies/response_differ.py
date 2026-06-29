#!/usr/bin/env python3
# Approach referenced from Arsenal (GPL-3.0); implementation original (clean-room).
"""Response differ — compare a baseline HTTP response against a payload variant
(status / length / time / body similarity) and flag whether the change is
significant. Pure stdlib; importable core (`diff_responses`) + thin CLI."""
from __future__ import annotations

import argparse
import difflib
import json
import ssl
import time
import urllib.request


def diff_responses(baseline: dict, variant: dict) -> dict:
    b_body = baseline.get("body", "") or ""
    v_body = variant.get("body", "") or ""
    similarity = difflib.SequenceMatcher(None, b_body, v_body).ratio()
    len_delta = len(v_body) - len(b_body)
    status_changed = baseline.get("status") != variant.get("status")
    time_delta = float(variant.get("elapsed_ms", 0)) - float(baseline.get("elapsed_ms", 0))
    significant = status_changed or similarity < 0.95 or abs(len_delta) > 50
    return {
        "status_changed": status_changed,
        "len_delta": len_delta,
        "time_delta_ms": round(time_delta, 1),
        "similarity": round(similarity, 4),
        "significant": significant,
    }


def _fetch(url: str, timeout: float = 10.0) -> dict:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    start = time.monotonic()
    req = urllib.request.Request(url, headers={"User-Agent": "amaterasu/response-differ"})
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
        body = r.read().decode("utf-8", "replace")
        status = r.status
    return {"status": status, "body": body, "elapsed_ms": (time.monotonic() - start) * 1000}


def main() -> int:
    ap = argparse.ArgumentParser(description="Diff baseline vs variant HTTP responses.")
    ap.add_argument("baseline_url")
    ap.add_argument("variant_url")
    a = ap.parse_args()
    out = diff_responses(_fetch(a.baseline_url), _fetch(a.variant_url))
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
