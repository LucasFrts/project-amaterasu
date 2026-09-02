"""Deterministic API-version correction for hunt leads.

The hunter routinely proposes `/api/front/v1/<resource>` for a resource whose live
route is v2/v3/v4 — on the 2026-09-01 stripchat run, 18 of 40 leads sat on a `/v1/`
path while the JS-mined catalog held only 3 such paths. Each of those leads burned a
full hunt to discover a 404 (they are most of the 32 verdicts with
surface_reached=False). The mined catalog already records the real version, so this
is a lookup, not a judgment call — fix it in code, before dispatch.

Pure and catalog-driven: with no catalog (or no sibling entry) every input is
returned unchanged, so a target we never mined behaves exactly as before.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

_VERSION_SEG = re.compile(r"^v(\d+)$")


def _split_version(path: str) -> tuple[str, int, str] | None:
    """(prefix, version_number, suffix) for the FIRST `/vN/` segment, else None."""
    segs = path.split("/")
    for i, seg in enumerate(segs):
        m = _VERSION_SEG.match(seg)
        if m:
            return "/".join(segs[:i]), int(m.group(1)), "/".join(segs[i + 1:])
    return None


def _norm_suffix(suffix: str) -> str:
    """Placeholder-insensitive resource key: `users/{target_id}/profile` and
    `users/{id}/profile` are the same route."""
    return re.sub(r"\{[^}]*\}", "{}", suffix).strip("/")


def _catalog_index(catalog_paths) -> dict:
    """normalized-suffix -> the version segment to use (an int, or None for "no
    version segment"). The catalog stores paths without the API mount prefix, so
    index by suffix only. A versionless catalog route always wins over a versioned
    one, whatever the iteration order: it is the call the application itself makes
    (mined straight out of its JS), so it is the one known to exist."""
    versionless: set = set()
    best: dict = {}
    for cand in catalog_paths:
        cs = _split_version(cand)
        if cs is None:
            key = _norm_suffix(cand)
            if key:
                versionless.add(key)
            continue
        _c_prefix, c_ver, c_suffix = cs
        key = _norm_suffix(c_suffix)
        if key:
            best[key] = max(c_ver, best.get(key, c_ver))
    idx: dict = {k: None for k in versionless}
    for k, v in best.items():
        idx.setdefault(k, v)
    return idx


def canonicalize_api_version(url: str, catalog_paths) -> str:
    """Rewrite `url`'s API-version segment to the version the mined catalog actually
    serves for that resource — or drop the segment when the catalog's route carries
    none. No-op when the path is already in the catalog, has no version segment, or
    the catalog knows no matching resource. Accepts a bare path or a full URL
    (scheme/host/query preserved)."""
    if not url or not catalog_paths:
        return url
    parts = urlsplit(url)
    path = parts.path or url
    if path in catalog_paths:
        return url
    split = _split_version(path)
    if split is None:
        return url
    prefix, cur, suffix = split
    best = _catalog_index(catalog_paths).get(_norm_suffix(suffix), "MISSING")
    if best == "MISSING" or best == cur:
        return url
    ver_seg = "" if best is None else f"/v{best}"
    new_path = f"{prefix}{ver_seg}" + (f"/{suffix}" if suffix else "")
    if not parts.scheme and not parts.netloc:
        return new_path
    return urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, parts.fragment))


def catalog_paths(apex_dir) -> set:
    """The mined `recon/api_catalog.json` path set for an apex dir. Fail-open: an
    absent or unreadable catalog yields an empty set, which makes every rewrite a
    no-op rather than blocking the hunt."""
    import json
    from pathlib import Path
    p = Path(apex_dir) / "recon" / "api_catalog.json"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return set()
    out: set = set()
    for entry in (data.get("catalog") or []):
        val = entry.get("path") if isinstance(entry, dict) else entry
        if isinstance(val, str) and val.startswith("/"):
            out.add(val)
    return out
