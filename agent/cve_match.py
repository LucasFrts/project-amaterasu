"""Deterministic fingerprint -> known-CVE matcher over the B2 watchstack-cve
corpus. Pure code: no LLM, no network. (spec: 2026-06-27-cve-matcher-design.md)
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from packaging.version import parse as _vparse, InvalidVersion

_OP_RE = re.compile(r"^\s*(<=|>=|==|=|<|>)?\s*(.+?)\s*$")


def _cmp(a: str, b: str) -> int:
    """-1/0/1 comparing version a vs b: PEP440 first, dotted-int fallback.

    Raises ValueError when neither side yields any digits (uncomparable).
    """
    try:
        pa, pb = _vparse(a), _vparse(b)
        return (pa > pb) - (pa < pb)
    except InvalidVersion:
        ta = tuple(int(x) for x in re.findall(r"\d+", a))
        tb = tuple(int(x) for x in re.findall(r"\d+", b))
        if not ta or not tb:
            raise ValueError("uncomparable versions")
        return (ta > tb) - (ta < tb)


def _satisfies_one(version: str, clause: str) -> bool:
    m = _OP_RE.match(clause)
    if not m:
        return False
    op, ver = m.group(1) or "==", m.group(2)
    try:
        c = _cmp(version, ver)
    except (ValueError, TypeError):
        return False
    return {"<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0,
            "==": c == 0, "=": c == 0}[op]


def _clause_dir(clause: str) -> str | None:
    """Return 'upper' for </<= clauses, 'lower' for >/>= clauses, None for
    bare/=/== (exact) clauses."""
    m = _OP_RE.match(clause)
    if not m:
        return None
    op = m.group(1) or "=="
    if op in ("<", "<="):
        return "upper"
    if op in (">", ">="):
        return "lower"
    return None


def _version_in_range(version: str, version_range: str) -> bool:
    """True iff `version` satisfies `version_range` (comma-separated clauses).

    Comma semantics:
    - All clauses same direction (all upper-bound OR all lower-bound) → OR:
      vulnerable if ANY clause satisfied.  Used for corpus patterns like
      ``<8.1.34, <8.2.30, <8.3.29`` (independent branches).
    - Mixed directions (at least one upper + one lower) → AND: a single
      bounded interval, e.g. ``>=1.0,<2.0``.
    - Single clause (incl. bare exact ``==``) → evaluate directly.

    Empty inputs or any parse failure → False (never raises)."""
    if not version or not version_range:
        return False
    clauses = [c for c in version_range.split(",") if c.strip()]
    if not clauses:
        return False
    try:
        if len(clauses) == 1:
            return _satisfies_one(version, clauses[0])
        dirs = {_clause_dir(c) for c in clauses}
        dirs.discard(None)
        if len(dirs) <= 1:
            # all same direction (or all exact) → OR
            return any(_satisfies_one(version, c) for c in clauses)
        else:
            # mixed directions → AND (bounded interval)
            return all(_satisfies_one(version, c) for c in clauses)
    except Exception:
        return False


_PKG = Path(__file__).resolve().parent.parent          # amaterasu/
CVE_INDEX = _PKG / "knowledge-base" / "watchstack-cve" / "_index.json"

_JUNK_PRODUCTS = {"http", "a", "an", "api", "app", "the", "core", "web",
                  "server", "it", "go"}
_CONF_VERSION = 0.9
_CONF_POSSIBLE = 0.4
_TIER_RANK = {"confirmed-version": 0, "possible": 1}


@lru_cache(maxsize=8)
def _load_index(path_str: str) -> tuple:
    """Load the B2 CVE index as a tuple of dicts. Cached by path. Missing or
    corrupt -> empty tuple (fail-soft)."""
    try:
        raw = json.loads(Path(path_str).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ()
    vals = raw.values() if isinstance(raw, dict) else raw
    return tuple(v for v in vals if isinstance(v, dict))


def _norm_products(cve: dict) -> list[str]:
    """Lowercased product/vendor tokens from a CVE, junk-guarded + comma-split.

    Each token is whitespace-collapsed (``' '.join(tok.split())``) so that
    multi-word names like ``'Nginx UI'`` normalise to ``'nginx ui'`` and do
    NOT accidentally equal a single-word fp token such as ``'nginx'``."""
    out: list[str] = []
    for field in ("product", "vendor"):
        for part in str(cve.get(field) or "").split(","):
            tok = " ".join(part.strip().lower().split())
            if len(tok) > 2 and tok not in _JUNK_PRODUCTS and tok not in out:
                out.append(tok)
    return out


def _fp_ok(tok: str) -> bool:
    """Junk-token guard shared with _norm_products: real product tokens only."""
    return len(tok) > 2 and tok not in _JUNK_PRODUCTS


def _fp_products(fp: dict) -> list[tuple]:
    """(product_token, version_or_None) pairs from a fingerprint."""
    pairs: list[tuple] = []
    server = fp.get("server", {}) or {}
    for name, ver in (server.get("versions") or {}).items():
        # A nested dict value (e.g. versions['js_libs'] = {'jquery': '2.2.4'})
        # is a one-level product->version map, not a product itself. Descend
        # into it and emit the real (lib, version) pairs; the parent key
        # ('js_libs') is a band label, never a product. Without this the whole
        # map stringifies into a single junk ('js_libs', "{...}") pair that
        # matches no CVE, hiding every JS-library version from the matcher.
        if isinstance(ver, dict):
            for lib, libver in ver.items():
                tok = str(lib).lower()
                if _fp_ok(tok):
                    pairs.append((tok, str(libver) if libver else None))
            continue
        tok = str(name).lower()
        if _fp_ok(tok):
            pairs.append((tok, str(ver) if ver else None))
    have = {p for p, _ in pairs}
    for t in list(server.get("tech", [])) + [server.get("webserver", "")]:
        base = re.split(r"[/:]", str(t).lower())[0].strip()
        if base and base not in have and _fp_ok(base):
            m = re.search(r"(\d+\.[\w.]+)", str(t))
            pairs.append((base, m.group(1) if m else None))
    for f in (fp.get("client", {}) or {}).get("frameworks", []):
        n = str(f.get("name", "")).lower()
        if n and _fp_ok(n):
            pairs.append((n, str(f.get("version")) if f.get("version") else None))
    return pairs


def fp_products(fp: dict) -> list[tuple]:
    """Public wrapper — (product_token, version_or_None) pairs from a
    fingerprint. See _fp_products for field semantics. Exposed so callers
    outside this module (cve_analyst.py, orchestrator.py) don't reach into
    a private name."""
    return _fp_products(fp)


def match_cves(fp: dict, *, index_path=CVE_INDEX) -> list[dict]:
    """Deterministic fingerprint -> known-CVE candidates over the B2 corpus.

    Returns ranked [{cve_id, product, fp_version, version_range, severity, cvss,
    impact_vector, exploit_links, tier, confidence}, ...]; [] on no match,
    missing index, or empty fp. A version that is KNOWN and OUT of range yields
    no candidate (not vulnerable). Pure (only the cached index read)."""
    if not fp:
        return []
    index = _load_index(str(index_path))
    fp_prods = _fp_products(fp)
    if not index or not fp_prods:
        return []
    out: list[dict] = []
    for cve in index:
        cve_prods = _norm_products(cve)
        if not cve_prods:
            continue
        matched = next(((fpp, fpv) for (fpp, fpv) in fp_prods
                        for cp in cve_prods if cp == fpp), None)
        if not matched:
            continue
        _fpp, fpv = matched
        vrange = cve.get("version_range")
        if fpv and vrange:
            if _version_in_range(fpv, vrange):
                tier, conf = "confirmed-version", _CONF_VERSION
            else:
                continue   # version known and NOT vulnerable -> drop
        else:
            tier, conf = "possible", _CONF_POSSIBLE
        out.append({
            "cve_id": cve.get("cve_id", ""),
            "product": cve.get("product", ""),
            "fp_version": fpv or "",
            "version_range": vrange or "",
            "severity": cve.get("severity", ""),
            "cvss": cve.get("cvss") or 0,
            "impact_vector": cve.get("impact_vector", ""),
            "exploit_links": cve.get("exploit_links") or [],
            "tier": tier,
            "confidence": conf,
        })
    out.sort(key=lambda c: (_TIER_RANK.get(c["tier"], 9), -float(c["cvss"] or 0)))
    return out
