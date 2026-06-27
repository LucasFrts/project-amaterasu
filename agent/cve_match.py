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


def _version_in_range(version: str, version_range: str) -> bool:
    """True iff `version` satisfies every comma-separated clause in
    `version_range` (e.g. '>=1.0,<2.0'). Bare version = exact match. Empty
    inputs or any parse failure -> False (never raises)."""
    if not version or not version_range:
        return False
    clauses = [c for c in version_range.split(",") if c.strip()]
    if not clauses:
        return False
    try:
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
    """Lowercased product/vendor tokens from a CVE, junk-guarded + comma-split."""
    out: list[str] = []
    for field in ("product", "vendor"):
        for part in str(cve.get(field) or "").split(","):
            tok = part.strip().lower()
            if len(tok) > 2 and tok not in _JUNK_PRODUCTS and tok not in out:
                out.append(tok)
    return out


def _fp_products(fp: dict) -> list[tuple]:
    """(product_token, version_or_None) pairs from a fingerprint."""
    pairs: list[tuple] = []
    server = fp.get("server", {}) or {}
    for name, ver in (server.get("versions") or {}).items():
        pairs.append((str(name).lower(), str(ver) if ver else None))
    have = {p for p, _ in pairs}
    for t in list(server.get("tech", [])) + [server.get("webserver", "")]:
        base = re.split(r"[/:]", str(t).lower())[0].strip()
        if base and base not in have:
            m = re.search(r"(\d+\.[\w.]+)", str(t))
            pairs.append((base, m.group(1) if m else None))
    for f in (fp.get("client", {}) or {}).get("frameworks", []):
        n = str(f.get("name", "")).lower()
        if n:
            pairs.append((n, str(f.get("version")) if f.get("version") else None))
    return pairs


def _word_match(a: str, b: str) -> bool:
    """True if token a is a whole word in b, or b is a whole word in a."""
    return (re.search(rf"\b{re.escape(a)}\b", b) is not None
            or re.search(rf"\b{re.escape(b)}\b", a) is not None)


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
                        for cp in cve_prods if _word_match(cp, fpp)), None)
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
