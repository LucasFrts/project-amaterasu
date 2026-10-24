"""Class bucketing for the request corpus (spec sec 1.5, plan Task 3).

GF-pattern-shaped param-name matching (xss, sqli, ssrf, lfi, open-redirect,
rce, idor) against the corpus's parameterized requests. This is a
**priority ordering, never a filter**: on a mature target the unusual param
name nobody wrote a pattern for is often the interesting one, so
`classify()` returning `[]` means "unbucketed", not "rejected" — the caller
(corpus_rank.py, Task 5) is responsible for keeping an unbucketed request
reachable through its sampled tail.

Patterns live in the tracked `agent/data/param_patterns.yaml` so tests never
depend on the gitignored vendored clone under
`dependencies/audit-sources/` (refreshed by `tools/vendor_gf_patterns.py`).
"""
from __future__ import annotations

import fnmatch
from pathlib import Path

import yaml

from amaterasu.agent.vuln_catalog import normalize_vuln_class

BUCKETS: tuple[str, ...] = (
    "xss", "sqli", "ssrf", "lfi", "open-redirect", "rce", "idor",
)

_DEFAULT_PATH = Path(__file__).resolve().parent / "data" / "param_patterns.yaml"

_CACHE: dict[str, list[str]] | None = None
_CACHE_PATH: Path | None = None


def load_patterns(path: Path | None = None) -> dict[str, list[str]]:
    """Class -> ordered list of param-name glob patterns, from the tracked
    YAML (default) or an explicit `path`. Keys outside `BUCKETS` (e.g. a
    drifted alias the vendor script didn't fold) are normalized through
    `normalize_vuln_class` and dropped if they still don't land in `BUCKETS`
    — this stays data, never a place to silently invent a new bucket."""
    global _CACHE, _CACHE_PATH
    p = Path(path) if path is not None else _DEFAULT_PATH
    if _CACHE is not None and _CACHE_PATH == p:
        return _CACHE
    raw = yaml.safe_load(p.read_text()) or {}
    if not isinstance(raw, dict):
        raise ValueError(f"param pattern file {p}: not a mapping")
    out: dict[str, list[str]] = {}
    for key, pats in raw.items():
        bucket = normalize_vuln_class(str(key))
        if bucket not in BUCKETS or not pats:
            continue
        out[bucket] = [str(pat) for pat in pats]
    if path is None:
        _CACHE, _CACHE_PATH = out, p
    return out


def _specificity(pattern: str) -> int:
    """How much of the pattern is literal text, not wildcard — the longer
    the literal remainder, the more confident a match on it is."""
    return len(pattern.replace("*", ""))


def _matches(pattern: str, name: str, url: str) -> bool:
    if fnmatch.fnmatch(name, pattern):
        return True
    # A path-shaped pattern (no name match) can still fire off the URL, e.g.
    # a `/file/` path segment feeding a query-string param named something
    # else entirely.
    literal = pattern.strip("*").lower()
    return bool(literal) and url and literal in url.lower()


def classify(param: str, *, url: str = "") -> list[str]:
    """Ordered bucket matches for `param`, best (most specific) match first.
    `[]` means no pattern recognized this param — it is NOT filtered out of
    the corpus, just unprioritized; see module docstring."""
    name = (param or "").strip().lower()
    patterns = load_patterns()
    hits: list[tuple[str, int]] = []
    for bucket in BUCKETS:
        best = 0
        for pat in patterns.get(bucket, []):
            if _matches(pat, name, url):
                best = max(best, _specificity(pat))
        if best:
            hits.append((bucket, best))
    hits.sort(key=lambda h: (-h[1], BUCKETS.index(h[0])))
    return [bucket for bucket, _ in hits]


def rank_key(param: str, *, url: str = "") -> tuple:
    """Total, deterministic sort key: classified requests rank ahead of
    unbucketed ones, more specific matches rank ahead of generic ones, and
    bucket order + the param name itself break any remaining tie — so two
    runs over the same corpus rank identically."""
    name = (param or "").strip().lower()
    patterns = load_patterns()
    best_spec = 0
    best_bucket_idx = len(BUCKETS)
    for bucket in BUCKETS:
        for pat in patterns.get(bucket, []):
            if _matches(pat, name, url):
                spec = _specificity(pat)
                if spec > best_spec:
                    best_spec = spec
                    best_bucket_idx = BUCKETS.index(bucket)
    classified = 0 if best_spec else 1
    return (classified, -best_spec, best_bucket_idx, name)
