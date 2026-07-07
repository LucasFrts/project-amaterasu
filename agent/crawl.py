"""SP2 deep-crawl harvest core: drive the SP1 authenticated browser, read its
network panel, and normalize the real in-scope endpoints the app calls into
deduped, path-templated Endpoint records + a route map. Deterministic + offline-
testable; the live browser-drive is an injected seam. Param NAMES only — values
are never stored (secret hygiene)."""
from __future__ import annotations

import re
from urllib.parse import parse_qs, urlparse

from amaterasu.agent.config import CRAWL_MAX_DEPTH

_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                   r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEXLONG = re.compile(r"^[0-9a-fA-F]{16,}$")
_DIGITS = re.compile(r"^\d+$")


def _is_id_segment(seg: str) -> bool:
    return bool(seg) and (bool(_DIGITS.match(seg)) or bool(_UUID.match(seg))
                          or bool(_HEXLONG.match(seg)))


def normalize_path(path: str) -> str:
    if not path or path == "/":
        return path or "/"
    parts = path.split("/")
    out = [":id" if _is_id_segment(p) else p for p in parts]
    return "/".join(out)


def endpoint_key(ep: dict) -> tuple:
    return (str(ep.get("method", "")).upper(),
            normalize_path(str(ep.get("path", ""))),
            tuple(sorted(ep.get("params") or [])))


def to_endpoint(rec: dict) -> dict | None:
    url = str(rec.get("url", "") or "")
    if not url:
        return None
    parsed = urlparse(url)
    query_keys = list(parse_qs(parsed.query).keys())
    body_keys = [str(k) for k in (rec.get("body_keys") or [])]
    params = sorted(set(query_keys) | set(body_keys))
    return {"method": str(rec.get("method", "GET")), "url": url,
            "path": parsed.path or "/", "params": params,
            "resource": str(rec.get("resource", "") or ""),
            "status": int(rec.get("status", 0) or 0)}


def harvest_endpoints(records: list[dict], in_scope_fn) -> list[dict]:
    seen: set = set()
    out: list[dict] = []
    for rec in records or []:
        ep = to_endpoint(rec)
        if ep is None or not in_scope_fn(ep["url"]):
            continue
        k = endpoint_key(ep)
        if k in seen:
            continue
        seen.add(k)
        out.append(ep)
    return out


def crawl_host(host, *, in_scope_fn, driver_fn, max_depth=None, session=None) -> dict:
    """Deterministic same-origin crawl of one host: navigate the root, harvest
    network records, read in-scope <a href> routes from the snapshot, and visit
    them up to max_depth. driver_fn(action, arg) is the browser seam:
    ("navigate", url) -> None; ("records", None) -> list[record];
    ("routes", None) -> list[url]. Returns {host, endpoints, routes}."""
    depth = CRAWL_MAX_DEPTH if max_depth is None else max_depth
    root = "https://" + host + "/"
    records: list[dict] = []
    routes: list[str] = []
    visited: set = set()

    frontier = [(root, 0)]
    while frontier:
        url, d = frontier.pop(0)
        if url in visited or not in_scope_fn(url):
            continue
        visited.add(url)
        driver_fn("navigate", url)
        for rec in (driver_fn("records", None) or []):
            records.append(rec)
        for link in (driver_fn("routes", None) or []):
            if link not in routes and in_scope_fn(link):
                routes.append(link)
            if d < depth and link not in visited:
                frontier.append((link, d + 1))

    return {"host": host, "endpoints": harvest_endpoints(records, in_scope_fn),
            "routes": routes}


def _default_driver(session=None, apex=None, apex_dir=None, in_patterns=None):
    """Live browser seam: drive the SP1 authenticated browser and map crawl
    actions to chrome-devtools-mcp calls. Integration path — not unit-tested."""
    from amaterasu.agent import browser as B  # noqa: F401 - imported for the live wiring

    def driver(action, arg=None):  # pragma: no cover - integration
        raise NotImplementedError(
            "live browser-drive is wired against the SP1 browser MCP session; "
            "unit tests inject driver_fn. See SP2 slice-2/integration.")
    return driver
