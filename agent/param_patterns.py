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

Two independent match sources, never conflated:

- **name match** — the param name itself against a glob pattern
  (`fnmatch`). This is the real signal and always outranks the other source.
- **path match** — a path-shaped pattern (e.g. `*file*`) found as a whole
  "word" inside the URL's *path* only (never the query string or the host).
  The query string is excluded on purpose: it is a bag of sibling param
  *names*, and matching against it would let one param's name classify a
  completely different param sitting next to it in the same request (the
  bug this module used to have — a request's `utm_source` param used to
  make every other param on that URL match `ssrf` via the `*source*`
  pattern). The host is excluded because a target's own domain name
  (`target.com`, `shop.example.com`, …) frequently collides with short
  pattern literals (`*target*`) and would classify every param on every
  request to that host.

  A path match requires >= 4 literal characters and a word-boundary hit
  (never a bare substring), so short bucket literals like `s`, `q`, `id`,
  `cat`, `go`, `src` can never fire off a URL — they still work fine as
  name matches, where a short literal next to a real param name is a much
  stronger signal than the same literal sitting inside an arbitrary URL.
"""
from __future__ import annotations

import fnmatch
import re
from pathlib import Path
from urllib.parse import urlparse

import yaml

from amaterasu.agent.vuln_catalog import normalize_vuln_class

BUCKETS: tuple[str, ...] = (
    "xss", "sqli", "ssrf", "lfi", "open-redirect", "rce", "idor",
)

_DEFAULT_PATH = Path(__file__).resolve().parent / "data" / "param_patterns.yaml"

_CACHE: dict[str, list[str]] | None = None
_CACHE_PATH: Path | None = None

# A path-match literal shorter than this is never trusted against a URL —
# patterns like "s", "q", "id", "cat", "go", "src" exist only as name
# patterns; sub-4-char literals are nearly guaranteed to appear incidentally
# in an arbitrary scheme/host/path (e.g. "s" inside "https").
_MIN_PATH_LITERAL = 4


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


def _name_match(pattern: str, name: str) -> bool:
    return bool(name) and fnmatch.fnmatch(name, pattern)


def _path_match(pattern: str, url: str) -> bool:
    """A path-shaped signal, deliberately narrow: literal must be
    >= `_MIN_PATH_LITERAL` chars and hit a word boundary inside the URL's
    *path* component only — never the query string (sibling param names
    live there) and never the scheme/host (a target's own domain routinely
    collides with short pattern literals)."""
    if not url:
        return False
    literal = pattern.strip("*").lower()
    if len(literal) < _MIN_PATH_LITERAL:
        return False
    path = urlparse(url).path.lower()
    if not path:
        return False
    return re.search(rf"(?<![a-z0-9]){re.escape(literal)}(?![a-z0-9])", path) is not None


def _best_matches(name: str, url: str) -> dict[str, tuple[int, int]]:
    """bucket -> (best_name_specificity, best_path_specificity) for every
    bucket with at least one match. A name match and a path match for the
    same bucket are tracked independently — a name match always outranks a
    path match regardless of either one's literal length (see module
    docstring); this function never merges the two into one score."""
    patterns = load_patterns()
    out: dict[str, tuple[int, int]] = {}
    for bucket in BUCKETS:
        best_name = 0
        best_path = 0
        for pat in patterns.get(bucket, []):
            if _name_match(pat, name):
                best_name = max(best_name, _specificity(pat))
            elif _path_match(pat, url):
                best_path = max(best_path, _specificity(pat))
        if best_name or best_path:
            out[bucket] = (best_name, best_path)
    return out


def classify(param: str, *, url: str = "") -> list[str]:
    """Ordered bucket matches for `param`, best match first: every bucket
    matched by the param *name* sorts ahead of every bucket matched only by
    a path-shaped URL signal (a name match is never outranked by a URL
    coincidence), and within each tier higher specificity sorts first.
    `[]` means no pattern recognized this param — it is NOT filtered out of
    the corpus, just unprioritized; see module docstring."""
    name = (param or "").strip().lower()
    hits = _best_matches(name, url)
    ordered = sorted(
        hits.items(),
        key=lambda h: (
            0 if h[1][0] else 1,   # name match before path-only match
            -h[1][0], -h[1][1],
            BUCKETS.index(h[0]),
        ),
    )
    return [bucket for bucket, _ in ordered]


def rank_key(param: str, *, url: str = "") -> tuple:
    """Total, deterministic sort key: classified requests rank ahead of
    unbucketed ones, a name match ranks ahead of a path-only match, more
    specific matches rank ahead of less specific ones, and bucket order +
    the param name itself break any remaining tie — so two runs over the
    same corpus rank identically.

    Name-derived and path-derived specificity are separate tuple
    components (name first) rather than one merged score: a path-only
    signal from the URL must never be able to outrank, or tie-break ahead
    of, a real name match on a sibling param in the same request."""
    name = (param or "").strip().lower()
    hits = _best_matches(name, url)
    if not hits:
        return (1, 1, 0, 0, len(BUCKETS), name)

    best_bucket, (best_name_spec, best_path_spec) = max(
        hits.items(),
        key=lambda h: (
            0 if h[1][0] else 1,
            h[1][0], h[1][1],
            -BUCKETS.index(h[0]),
        ),
    )
    name_classified = 0 if best_name_spec else 1
    return (0, name_classified, -best_name_spec, -best_path_spec,
            BUCKETS.index(best_bucket), name)
