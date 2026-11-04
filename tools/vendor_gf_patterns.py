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

# The tracked YAML's explanatory header -- `--write` used to `yaml.safe_dump`
# straight over the file with no header at all (finding #3), silently
# dropping the comment block that documents why the file is tracked and how
# a pattern is matched. Re-emitted verbatim ahead of the dumped mapping.
_OUT_HEADER = """\
# Repo-native translation of the GF-pattern param-name corpus
# (https://github.com/coffinxp/GFpattren / tomnomnom/gf), one list of
# glob-style param-name patterns per class in agent.param_patterns.BUCKETS.
#
# Tracked in git on purpose (spec sec 1.5 / plan Task 3): the bucketer is a
# PRIORITY ORDERING over a corpus that must still reach the budget even when
# nothing here matches, so tests must never depend on the gitignored vendored
# clone under dependencies/audit-sources/. Regenerate/refresh with
# tools/vendor_gf_patterns.py, then hand-review the diff before committing —
# the script never overwrites this file silently.
#
# A pattern is matched case-insensitively against the raw param name with
# fnmatch globs ('*' = any run of chars); a bare word matches the whole name.
"""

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

# A token shorter than this is near-guaranteed regex/character-class debris
# ("zA" out of "[a-zA-Z]", "aZ", single flag letters, ...), not a plausible
# param-name fragment -- and even at >=4 chars a few common non-param words
# fall straight out of the regex syntax itself (a protocol literal like
# "https?", HTML/JSON scaffolding words the alternation incidentally
# contains, etc). Finding #3: the old extractor kept any >=2-char run
# unconditionally, so a refresh could add a garbage glob that matches
# almost every request (see agent/param_patterns.py's own >=4-char,
# word-boundary discipline for path-shaped patterns -- this is the same
# floor, enforced at the source instead of only at match time).
_MIN_TOKEN_LEN = 4
_TOKEN_DENYLIST = frozenset({
    "https", "http", "www", "com", "org", "net",
    "true", "false", "null", "none",
    "json", "html", "xml", "utf",
})


def _extract_tokens(regex_text: str) -> list[str]:
    """Pull plausible literal param-name tokens out of a gf-style regex
    alternation. Best-effort and deliberately conservative: we only keep
    bare word-ish runs of a minimum length, never re-emit the regex itself
    (it is never evaluated as a pattern against live data by this script or
    by `param_patterns.classify`, which only ever sees the glob strings this
    function returns), and never a known regex/protocol debris word."""
    seen: list[str] = []
    for tok in _TOKEN_RE.findall(regex_text):
        t = tok.lower()
        if t in seen or len(t) < _MIN_TOKEN_LEN or t in _TOKEN_DENYLIST:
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


def merge(
    existing: dict[str, list[str]],
    fresh: dict[str, list[str]],
    *,
    drop: dict[str, set[str]] | None = None,
) -> dict[str, list[str]]:
    """Per-bucket merge, existing entries first (preserves hand-curated
    ordering/specificity), new tokens appended, never duplicated.

    Union-only was finding #3: every refresh could only ever widen a
    bucket, so a bad pattern vendored once (e.g. before `_extract_tokens`
    gained its length floor + denylist) stayed forever. `drop` lets a
    refresh explicitly prune a bucket entry -- by exact glob string -- out
    of BOTH `existing` and `fresh` before the union, so a hand-reviewed
    cleanup (`--drop class:glob`) can retire a bad pattern instead of only
    ever adding more."""
    drop = drop or {}
    merged: dict[str, list[str]] = {}
    for bucket in sorted(set(existing) | set(fresh)):
        doomed = drop.get(bucket, set())
        combined = [pat for pat in existing.get(bucket, []) if pat not in doomed]
        for pat in fresh.get(bucket, []):
            if pat not in combined and pat not in doomed:
                combined.append(pat)
        merged[bucket] = combined
    return merged


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--clone-dir", type=Path, default=DEFAULT_CLONE_DIR)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--write", action="store_true",
                     help="actually overwrite --out; default is dry-run")
    ap.add_argument("--drop", action="append", default=[],
                     metavar="BUCKET:GLOB",
                     help="prune this exact glob out of BUCKET (existing and "
                          "fresh); repeatable. A reviewed way to retire a bad "
                          "pattern instead of only ever adding more.")
    args = ap.parse_args(argv)

    drop: dict[str, set[str]] = {}
    for spec in args.drop:
        bucket, _, glob = spec.partition(":")
        if not glob:
            print(f"--drop expects BUCKET:GLOB, got {spec!r}", file=sys.stderr)
            return 2
        drop.setdefault(bucket, set()).add(glob)

    existing: dict[str, list[str]] = {}
    if args.out.exists():
        existing = yaml.safe_load(args.out.read_text()) or {}

    fresh = parse_upstream(args.clone_dir)
    if not fresh and not drop:
        print(f"no usable pattern files found under {args.clone_dir} "
              "(clone the upstream repo there first) — nothing to merge.",
              file=sys.stderr)
        return 1

    merged = merge(existing, fresh, drop=drop)
    added = {b: len(merged[b]) - len(existing.get(b, [])) for b in merged}
    for bucket, n in added.items():
        if n:
            print(f"{bucket}: +{n} pattern(s) ({len(merged[bucket])} total)")
        elif n < 0:
            print(f"{bucket}: {n} pattern(s) ({len(merged[bucket])} total)")

    if not args.write:
        print("dry-run — re-run with --write to update "
              f"{args.out}, then review the diff before committing.")
        return 0

    dumped = yaml.safe_dump(merged, sort_keys=True, default_flow_style=False)
    args.out.write_text(_OUT_HEADER + "\n" + dumped)
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
