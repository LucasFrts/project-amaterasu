#!/usr/bin/env python3
"""Regenerate/refresh `agent/data/param_patterns.yaml` from a local clone of
the upstream GF-pattern repo (https://github.com/coffinxp/GFpattren, same
shape as the original tomnomnom/gf `patterns/*.json` files — a `flags` field
plus a single big `|`-joined regex alternation per class).

The clone is UNTRUSTED DATA: this script only reads and regex-parses its
text to pull out literal param-name tokens. It never `import`s, `exec`s, or
shells out to anything inside the clone.

Usage:
    python3 tools/vendor_gf_patterns.py [--clone-dir DIR] [--out FILE] --write

Without `--write` this only prints a summary of what would change — the
tracked YAML is never overwritten silently; review the diff, then re-run
with `--write` and commit it as its own change.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CLONE_DIR = REPO_ROOT / "dependencies" / "audit-sources" / "gf-patterns"
DEFAULT_OUT = REPO_ROOT / "agent" / "data" / "param_patterns.yaml"

# upstream gf class file stem -> this repo's canonical bucket. Only buckets
# in agent.param_patterns.BUCKETS are ever written; anything else is skipped.
_CLASS_ALIASES = {
    "redirect": "open-redirect",
    "ssti": "rce",  # no dedicated bucket yet; fold into the closest neighbor
    "lfi": "lfi",
    "ssrf": "ssrf",
    "xss": "xss",
    "sqli": "sqli",
    "rce": "rce",
    "idor": "idor",
}

_TOKEN_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{1,40}")


def _extract_tokens(regex_text: str) -> list[str]:
    """Pull plausible literal param-name tokens out of a gf-style regex
    alternation. Best-effort and deliberately conservative: we only keep
    bare word-ish runs, never re-emit the regex itself (it is never
    evaluated as a pattern against live data by this script or by
    `param_patterns.classify`, which only ever sees the glob strings this
    function returns)."""
    seen: list[str] = []
    for tok in _TOKEN_RE.findall(regex_text):
        t = tok.lower()
        if t in seen or len(t) < 2:
            continue
        seen.append(t)
    return seen


def parse_upstream(clone_dir: Path) -> dict[str, list[str]]:
    """clone_dir/*.json (gf pattern shape: {"flags": ..., "pattern": "a|b|c"})
    -> canonical bucket -> ordered, deduped glob patterns. Missing/malformed
    files are skipped, never raised — a partial upstream clone still yields
    a partial, usable refresh."""
    out: dict[str, list[str]] = {}
    if not clone_dir.is_dir():
        return out
    for path in sorted(clone_dir.glob("*.json")):
        bucket = _CLASS_ALIASES.get(path.stem.lower())
        if bucket is None:
            continue
        try:
            raw = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        pattern = raw.get("pattern") if isinstance(raw, dict) else None
        if not isinstance(pattern, str):
            continue
        for alt in pattern.split("|"):
            for tok in _extract_tokens(alt):
                glob = f"*{tok}*"
                out.setdefault(bucket, [])
                if glob not in out[bucket] and tok not in out[bucket]:
                    out[bucket].append(glob)
    return out


def merge(existing: dict[str, list[str]], fresh: dict[str, list[str]]) -> dict[str, list[str]]:
    """Union per bucket, existing entries first (preserves hand-curated
    ordering/specificity), new tokens appended, never duplicated."""
    merged: dict[str, list[str]] = {}
    for bucket in sorted(set(existing) | set(fresh)):
        combined = list(existing.get(bucket, []))
        for pat in fresh.get(bucket, []):
            if pat not in combined:
                combined.append(pat)
        merged[bucket] = combined
    return merged


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--clone-dir", type=Path, default=DEFAULT_CLONE_DIR)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--write", action="store_true",
                     help="actually overwrite --out; default is dry-run")
    args = ap.parse_args(argv)

    existing: dict[str, list[str]] = {}
    if args.out.exists():
        existing = yaml.safe_load(args.out.read_text()) or {}

    fresh = parse_upstream(args.clone_dir)
    if not fresh:
        print(f"no usable pattern files found under {args.clone_dir} "
              "(clone the upstream repo there first) — nothing to merge.",
              file=sys.stderr)
        return 1

    merged = merge(existing, fresh)
    added = {b: len(merged[b]) - len(existing.get(b, [])) for b in merged}
    for bucket, n in added.items():
        if n:
            print(f"{bucket}: +{n} pattern(s) ({len(merged[bucket])} total)")

    if not args.write:
        print("dry-run — re-run with --write to update "
              f"{args.out}, then review the diff before committing.")
        return 0

    args.out.write_text(yaml.safe_dump(merged, sort_keys=True, default_flow_style=False))
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
