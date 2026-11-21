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


# ── request-body schema -> body_shape (deterministic IIV/mass-assign feed) ────
# The IIV / mass-assignment battery binds its `improper-input-validation`
# templates ONLY to an endpoint carrying an observed request `body_shape`
# (`loader._iv_can_bind`). explore_bot's live browser capture was the only
# source of one, and it routinely captures zero on a real SPA. A reachable spec
# is a deterministic, bot-independent map of every write body the app accepts,
# so we flatten each body-verb operation's JSON schema into the SAME
# `{dotted.field: pytype}` shape `corpus._flatten_json_shape` produces.

_BODY_VERBS = ("post", "put", "patch")
# OpenAPI/JSON-Schema `type` -> the Python `type(v).__name__` label corpus uses,
# so a spec-derived shape is indistinguishable in kind from an observed one.
_OAS_TYPE_TO_PY = {
    "string": "str", "integer": "int", "number": "float",
    "boolean": "bool", "array": "list", "object": "dict",
}
_SCHEMA_MAX_DEPTH = 6


def _resolve_ref(ref, spec, _seen):
    """Resolve a local `$ref` (`#/definitions/X`, `#/components/schemas/X`, any
    `#/a/b/c`) against `spec`. Returns the target mapping, or None on a miss,
    a non-local ref, or a cycle. Pure, fail-open."""
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return None
    if ref in _seen:
        return None  # cycle guard
    node = spec
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node if isinstance(node, dict) else None


def _flatten_schema(schema, spec, *, prefix="", depth=0, _seen=None) -> dict:
    """Flatten a JSON-Schema object's `properties` into `{dotted.key: pytype}`,
    mirroring `corpus._flatten_json_shape`. Resolves local `$ref`s, recurses
    into nested objects (dotted keys), bounded by `_SCHEMA_MAX_DEPTH`. Never
    raises; an unparseable node is skipped."""
    out: dict[str, str] = {}
    if not isinstance(schema, dict) or depth > _SCHEMA_MAX_DEPTH:
        return out
    _seen = set(_seen or ())
    ref = schema.get("$ref")
    if ref:
        if ref in _seen:
            return out  # cycle
        resolved = _resolve_ref(ref, spec, _seen)
        return _flatten_schema(resolved, spec, prefix=prefix, depth=depth,
                               _seen=_seen | {ref}) if resolved else out
    # Compositional schemas (allOf/oneOf/anyOf): merge each branch's fields.
    for comb in ("allOf", "oneOf", "anyOf"):
        for sub in schema.get(comb) or []:
            out.update(_flatten_schema(sub, spec, prefix=prefix, depth=depth + 1,
                                       _seen=_seen))
    props = schema.get("properties")
    if isinstance(props, dict):
        for name, sub in props.items():
            if not isinstance(name, str) or not isinstance(sub, dict):
                continue
            key = f"{prefix}.{name}" if prefix else name
            sub_ref = sub.get("$ref")
            sub_resolved = (_resolve_ref(sub_ref, spec, _seen)
                            if sub_ref else sub)
            stype = (sub_resolved or {}).get("type") if isinstance(sub_resolved, dict) else None
            if stype == "object" or (isinstance(sub_resolved, dict)
                                      and sub_resolved.get("properties")):
                nested = _flatten_schema(sub_resolved, spec, prefix=key,
                                         depth=depth + 1, _seen=_seen)
                if nested:
                    out.update(nested)
                else:
                    out[key] = "dict"
            else:
                out[key] = _OAS_TYPE_TO_PY.get(stype, "str")
    return out


def _operation_body_schema(op: dict, spec: dict):
    """The request-body JSON schema for one operation: Swagger 2.0's `in: body`
    param `schema`, or OpenAPI 3.x's `requestBody.content[json].schema` (any
    content type when no JSON one is declared). None when there is none."""
    rb = op.get("requestBody")
    if isinstance(rb, dict):
        content = rb.get("content")
        if isinstance(content, dict):
            for ct in ("application/json", "application/*+json"):
                node = content.get(ct)
                if isinstance(node, dict) and node.get("schema"):
                    return node["schema"]
            for node in content.values():
                if isinstance(node, dict) and node.get("schema"):
                    return node["schema"]
    for p in op.get("parameters") or []:
        if isinstance(p, dict) and p.get("in") == "body" and p.get("schema"):
            return p["schema"]
    return None


def spec_to_body_shapes(spec) -> list[dict]:
    """`[{method, path, body_shape}]` for every POST/PUT/PATCH operation that
    accepts a request body. `path` is prefixed+normalized exactly like
    `spec_to_catalog`'s. `body_shape` is the flattened schema, or -- when the
    spec declares a body but no usable schema -- a minimal placeholder shape
    from the operation's param names (the privileged-field template binds to
    ANY non-empty body, so a schemaless body verb must not be dropped).
    Deterministic, sorted, de-duped. Fail-open: a bad op is skipped."""
    if not isinstance(spec, dict):
        return []
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        return []
    prefixes = base_prefixes(spec)
    seen: set[tuple[str, str]] = set()
    out: list[dict] = []
    for raw_path, item in sorted(paths.items()):
        if not isinstance(raw_path, str) or not isinstance(item, dict):
            continue
        path_level_params = item.get("parameters")
        for method in _BODY_VERBS:
            op = item.get(method)
            if not isinstance(op, dict) or not _has_request_body(op):
                continue
            schema = _operation_body_schema(op, spec)
            shape = _flatten_schema(schema, spec) if schema is not None else {}
            if not shape:
                # Schemaless body verb: fall back to param names so the endpoint
                # still carries a non-empty body the IIV templates can bind to.
                names = _query_param_names(path_level_params, op.get("parameters"))
                shape = {n: "str" for n in names} or {"body": "str"}
            for prefix in prefixes:
                norm = _jm.normalize_path(prefix + raw_path)
                if not norm or not norm.startswith("/"):
                    continue
                key = (method.upper(), norm)
                if key in seen:
                    continue
                seen.add(key)
                out.append({"method": method.upper(), "path": norm,
                            "body_shape": dict(shape)})
    return sorted(out, key=lambda e: (e["path"], e["method"]))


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
        return {"catalog": [], "body_shapes": [], "version": None, "parsed": False}
    version = str(spec.get("openapi") or spec.get("swagger") or "")
    return {"catalog": spec_to_catalog(spec),
            "body_shapes": spec_to_body_shapes(spec),
            "version": version, "parsed": True}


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
            # Absolute-URL body endpoints: the deterministic IIV/mass-assign
            # body feed. `base` is the host root the spec was fetched under, so
            # `base + path` is the live endpoint the battery will mutate.
            body_endpoints = [
                {"method": bs["method"], "path": bs["path"],
                 "url": base + bs["path"], "body_shape": dict(bs["body_shape"])}
                for bs in res.get("body_shapes") or []
            ]
            return {"catalog": res["catalog"], "spec_url": url,
                    "body_endpoints": body_endpoints,
                    "version": res["version"], "scanned": scanned}
    return {"catalog": [], "spec_url": None, "body_endpoints": [],
            "version": None, "scanned": scanned}


# ── network seams (mirror js_api_miner) ───────────────────────────────────────

_PROXY = os.environ.get("AMATERASU_BROWSER_PROXY", "http://127.0.0.1:8888")
_UA = _jm._UA


def _proxy_get(url: str, timeout: int = 30) -> str:  # pragma: no cover - network seam
    return _jm._proxy_get(url, timeout=timeout)


def _direct_get(url: str, timeout: int = 30) -> str:  # pragma: no cover - network seam
    return _jm._direct_get(url, timeout=timeout)
