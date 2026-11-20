"""OpenAPI / Swagger spec miner (recon surface-expansion).

The battery template `info-disclosure/api-docs.yaml` only DETECTS that a
Swagger/OpenAPI spec is exposed (`/swagger.json`, `/openapi.json`,
`/v2/api-docs`, `/v3/api-docs`, `/api-docs`) — it never consumes the fetched
document. A reachable in-scope spec is a complete, machine-readable map of the
app's REST surface (paths + methods + params). This module parses it and seeds
the discovered endpoints into the hunt worklist, exactly the way
`js_api_miner` seeds endpoints mined from JS bundles.

Deterministic + pure (NO LLM — this is plain parsing). The one integration
seam (`body_fn`, which fetches a spec over egress) is injected, so tests never
touch the network. Fail-open / fail-closed:
  * a spec that won't fetch or parse is skipped, never raised;
  * a malformed path/operation entry is skipped, never crashes the parse;
  * `mine_host` only fetches a candidate URL its injected `allow_fn` permits
    (scope gate, fail-closed — the orchestrator passes `ScopeGate.allows`).

The catalog shape (`{method, path, sensitive, params}`) and the surface-item
shape are IDENTICAL to `js_api_miner`'s — `catalog_to_surface` reuses the JS
miner's own converter, then relabels `source`/`case` so downstream
(triage/hunt/auth_hunt) consumes spec-seeded endpoints with no further change.
"""
from __future__ import annotations

import json
import os
from collections.abc import Callable

from amaterasu.agent import js_api_miner as _jm
from amaterasu.agent.endpoint_matrix import is_sensitive

# The well-known spec locations the battery `api-docs.yaml` already probes for,
# plus the two ASP.NET / common variants. Ordered: first non-empty catalog wins.
DEFAULT_SPEC_PATHS: tuple[str, ...] = (
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/v2/api-docs",
    "/api-docs",
    "/swagger/v1/swagger.json",
)

_HTTP_METHODS = ("get", "post", "put", "delete", "patch")


# ── spec loading ──────────────────────────────────────────────────────────────

def load_spec(text):
    """Parse a fetched spec document into a mapping. Accepts a JSON or YAML
    string/bytes, or an already-parsed dict (passed through). Returns the dict,
    or None if it doesn't parse into a mapping. Fail-open — never raises."""
    if isinstance(text, dict):
        return text
    if text is None:
        return None
    if isinstance(text, bytes):
        try:
            text = text.decode("utf-8", "replace")
        except Exception:
            return None
    if not isinstance(text, str) or not text.strip():
        return None
    # JSON first (every real /swagger.json is JSON and parses faster); YAML is a
    # JSON superset so a YAML load also covers the `.yaml` specs some apps expose.
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except Exception:
        pass
    try:
        import yaml
        obj = yaml.safe_load(text)
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def is_openapi_spec(spec) -> bool:
    """True if the mapping looks like a Swagger 2.0 or OpenAPI 3.x document."""
    if not isinstance(spec, dict):
        return False
    return bool(spec.get("swagger") or spec.get("openapi"))


# ── basePath / servers prefix ─────────────────────────────────────────────────

def base_prefixes(spec) -> list[str]:
    """The path prefix(es) every operation path is relative to.

    Swagger 2.0 -> `basePath` (default "").
    OpenAPI 3.x -> the PATH component of each `servers[].url` (default "").
    A root ("/" or scheme://host/) prefix collapses to "" so paths don't double
    up a leading slash. Returns a de-duped, order-preserving list (never empty)."""
    out: list[str] = []
    if not isinstance(spec, dict):
        return [""]
    if spec.get("swagger"):
        bp = _norm_prefix(spec.get("basePath") or "")
        out.append(bp)
    else:
        for srv in spec.get("servers") or []:
            if not isinstance(srv, dict):
                continue
            url = srv.get("url") or ""
            if not isinstance(url, str):
                continue
            from urllib.parse import urlsplit
            path = urlsplit(url).path if "://" in url else url
            out.append(_norm_prefix(path))
    # de-dupe, preserve order, never return empty
    seen: set[str] = set()
    uniq = [p for p in out if not (p in seen or seen.add(p))]
    return uniq or [""]


def _norm_prefix(p: str) -> str:
    """Normalize a base prefix: a bare root ("", "/") -> ""; otherwise ensure a
    single leading slash and no trailing slash."""
    p = (p or "").strip()
    if not p or p == "/":
        return ""
    if not p.startswith("/"):
        p = "/" + p
    return p.rstrip("/")


# ── parameters ────────────────────────────────────────────────────────────────

def _query_param_names(*param_lists) -> list[str]:
    """Ordered, unique `in: query` parameter names across the given parameter
    lists (path-level + operation-level). Non-dict / non-query entries skipped."""
    names: list[str] = []
    for plist in param_lists:
        if not isinstance(plist, list):
            continue
        for p in plist:
            if not isinstance(p, dict):
                continue
            if p.get("in") != "query":
                continue
            name = p.get("name")
            if isinstance(name, str) and name and name not in names:
                names.append(name)
    return names


def _has_request_body(operation: dict) -> bool:
    """Swagger 2.0 `in: body` param OR OpenAPI 3.x `requestBody` present."""
    if operation.get("requestBody"):
        return True
    for p in operation.get("parameters") or []:
        if isinstance(p, dict) and p.get("in") in ("body", "formData"):
            return True
    return False


# ── spec -> catalog (same shape as js_api_miner.build_catalog) ────────────────

def spec_to_catalog(spec) -> list[dict]:
    """Parse a loaded spec into `[{method, path, sensitive, params}]`, the exact
    shape `js_api_miner.build_catalog` emits. Paths are prefixed with every
    `basePath`/`servers` prefix and normalized (`{id}` placeholders, no query /
    trailing slash). `params` are the literal `in: query` keys, or the shared
    `infer_params` fallback (an `{id}` path -> id, a search path -> q, a
    body verb -> body). Deterministic, sorted by path then method, de-duped.
    Robust: a malformed path item / operation is skipped, never raised."""
    if not isinstance(spec, dict):
        return []
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        return []
    prefixes = base_prefixes(spec)

    # (method, normalized-path) -> ordered query-param names
    eps: dict[tuple[str, str], list[str]] = {}
    for raw_path, item in paths.items():
        if not isinstance(raw_path, str) or not isinstance(item, dict):
            continue
        path_level_params = item.get("parameters")
        for method in _HTTP_METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            qparams = _query_param_names(path_level_params, op.get("parameters"))
            if not qparams and _has_request_body(op):
                qparams = ["body"]
            for prefix in prefixes:
                norm = _jm.normalize_path(prefix + raw_path)
                if not norm or not norm.startswith("/"):
                    continue
                key = (method.upper(), norm)
                bucket = eps.setdefault(key, [])
                for q in qparams:
                    if q not in bucket:
                        bucket.append(q)

    out: list[dict] = []
    for (meth, path) in sorted(eps, key=lambda k: (k[1], k[0])):
        params = eps[(meth, path)] or _jm.infer_params(meth, path)
        out.append({"method": meth, "path": path,
                    "sensitive": is_sensitive(path), "params": params})
    return out


def mine_spec(text) -> dict:
    """Load + parse one spec document. Returns
    `{catalog, version, parsed}` — `parsed` False if it didn't load or wasn't a
    spec. Fail-open: never raises."""
    spec = load_spec(text)
    if not is_openapi_spec(spec):
        return {"catalog": [], "version": None, "parsed": False}
    version = str(spec.get("openapi") or spec.get("swagger") or "")
    return {"catalog": spec_to_catalog(spec), "version": version, "parsed": True}


# ── catalog -> hunt surface (reuses the js miner's converter) ──────────────────

def catalog_to_surface(catalog: list[dict], host: str, *,
                       base_url: str | None = None,
                       instances: list[dict] | None = None) -> list[dict]:
    """Convert a spec-mined catalog into ranked hunt surface items, IDENTICAL in
    shape to the JS miner's (it reuses `js_api_miner.catalog_to_surface`), then
    relabels `source`/`case` so telemetry can tell a spec-seeded endpoint apart
    from a js-catalog one. Downstream (triage/hunt/auth_hunt) consumes it
    unchanged."""
    items = _jm.catalog_to_surface(catalog, host, base_url=base_url,
                                   instances=instances)
    for it in items:
        it["source"] = "openapi_miner"
        it["case"] = "openapi-spec"
    return items


# ── fetch orchestration (body_fn + allow_fn injected) ─────────────────────────

def mine_host(base_url: str, *, body_fn: Callable[[str], str],
              candidate_paths: tuple[str, ...] | list[str] = DEFAULT_SPEC_PATHS,
              allow_fn: Callable[[str], bool] | None = None) -> dict:
    """Probe a host's well-known spec locations and parse the first that yields a
    non-empty catalog.

    `body_fn(url) -> spec text` is the injected fetch seam (over egress). For
    each candidate the URL is first checked against `allow_fn` (the scope gate,
    fail-closed — a denied or un-checkable URL is skipped, never fetched). Each
    fetch/parse is fail-open: a 404 / timeout / malformed spec moves to the next
    candidate. Returns `{catalog, spec_url, version, scanned}` — `catalog` empty
    and `spec_url` None when nothing parsed."""
    base = (base_url or "").rstrip("/")
    scanned = 0
    for path in candidate_paths or ():
        url = base + path
        if allow_fn is not None:
            try:
                if not allow_fn(url):
                    continue
            except Exception:
                continue  # fail-closed: an un-checkable URL is not fetched
        try:
            text = body_fn(url)
        except Exception:
            continue
        scanned += 1
        res = mine_spec(text)
        if res["catalog"]:
            return {"catalog": res["catalog"], "spec_url": url,
                    "version": res["version"], "scanned": scanned}
    return {"catalog": [], "spec_url": None, "version": None, "scanned": scanned}


# ── network seams (mirror js_api_miner) ───────────────────────────────────────

_PROXY = os.environ.get("AMATERASU_BROWSER_PROXY", "http://127.0.0.1:8888")
_UA = _jm._UA


def _proxy_get(url: str, timeout: int = 30) -> str:  # pragma: no cover - network seam
    return _jm._proxy_get(url, timeout=timeout)


def _direct_get(url: str, timeout: int = 30) -> str:  # pragma: no cover - network seam
    return _jm._direct_get(url, timeout=timeout)
