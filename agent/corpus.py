"""The request record and the corpus (Task 1,
docs/superpowers/plans/2026-10-24-request-corpus-pipeline.md).

A corpus entry is a `RequestRecord` — a parameterized HTTP *request*, not a URL
string — because battery templates (`agent/battery/schema.py`'s `Send`) already
support `inject_at: param|path|header|body` and a GET-query-only corpus cannot
reach JSON bodies, headers or path segments. This module is pure: no network, no
`send_fn`, no scope gate. Downstream stages (probe, battery) inject those seams
themselves.

`body_shape` records only the *keys* of a JSON body (its shape), never the
values — a corpus is a map of injection surface, not a store of captured user
data.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Iterable
from urllib.parse import parse_qsl, urlparse

# Path segments that look like an id (numeric, UUID, or a long opaque token)
# normalize to a placeholder so two hits on the same endpoint with different
# ids collapse to one record_key.
_NUMERIC_SEGMENT = re.compile(r"^\d+$")
_UUID_SEGMENT = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_ID_PLACEHOLDER = "{id}"


@dataclass
class RequestRecord:
    """One parameterized HTTP request surfaced by recon/crawl/archive mining.

    `path_params` and `query_params` map name -> example value (the corpus keeps
    one example value per shape, for probing); `body_shape` maps body field name
    -> its JSON type name (never the value itself).
    """

    method: str
    url: str
    path_params: dict = field(default_factory=dict)
    query_params: dict = field(default_factory=dict)
    headers: dict = field(default_factory=dict)
    content_type: str | None = None
    body_shape: dict | None = None
    auth_level: str = "anon"          # "anon" | "authed"
    source: str = ""
    last_seen: str | None = None


def _normalize_path(path: str) -> tuple[str, dict]:
    """Return (path-with-id-segments-normalized, {placeholder-index: example value})."""
    segments = path.split("/")
    path_params: dict = {}
    normalized = []
    for seg in segments:
        if seg and (_NUMERIC_SEGMENT.match(seg) or _UUID_SEGMENT.match(seg)):
            idx = len(path_params)
            name = f"{_ID_PLACEHOLDER}{idx}" if idx else _ID_PLACEHOLDER
            path_params[name] = seg
            normalized.append(_ID_PLACEHOLDER)
        else:
            normalized.append(seg)
    return "/".join(normalized), path_params


def _json_shape(body) -> dict | None:
    """Shallow key -> type-name map for a JSON object body. Never keeps values."""
    if not isinstance(body, dict):
        return None
    return {k: type(v).__name__ for k, v in body.items()}


def from_url(url: str, *, method: str = "GET", source: str) -> RequestRecord:
    """Build a record from a bare URL (archive/content-discovery sources: gau,
    katana, waybackurls — GET, query-string params only, no body/headers)."""
    parsed = urlparse(url)
    query_params = dict(parse_qsl(parsed.query, keep_blank_values=True))
    _, path_params = _normalize_path(parsed.path)
    base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    return RequestRecord(
        method=method.upper(),
        url=base_url,
        path_params=path_params,
        query_params=query_params,
        source=source,
    )


def from_capture(cap: dict, *, source: str) -> RequestRecord:
    """Build a record from a captured request dict (crawl/replay/browser shape:
    method, url, headers, body — body may be a JSON string or already-parsed dict)."""
    method = str(cap.get("method", "GET")).upper()
    url = cap.get("url", "")
    parsed = urlparse(url)
    query_params = dict(parse_qsl(parsed.query, keep_blank_values=True))
    _, path_params = _normalize_path(parsed.path)
    base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    headers = dict(cap.get("headers") or {})

    content_type = None
    for k, v in headers.items():
        if k.lower() == "content-type":
            content_type = v
            break

    body_shape = None
    body = cap.get("body")
    if body is not None:
        if isinstance(body, str):
            try:
                body = json.loads(body)
            except (ValueError, TypeError):
                body = None
        body_shape = _json_shape(body)

    auth_level = cap.get("auth_level", "anon")

    return RequestRecord(
        method=method,
        url=base_url,
        path_params=path_params,
        query_params=query_params,
        headers=headers,
        content_type=content_type,
        body_shape=body_shape,
        auth_level=auth_level,
        source=source,
        last_seen=cap.get("last_seen"),
    )


def record_key(r: RequestRecord) -> tuple:
    """Dedup key: same endpoint + same injection shape collapse, regardless of
    the concrete values the corpus happened to capture."""
    parsed = urlparse(r.url)
    normalized_path, _ = _normalize_path(parsed.path)
    body_keys = tuple(sorted(r.body_shape.keys())) if r.body_shape else ()
    return (
        r.method,
        f"{parsed.scheme}://{parsed.netloc}{normalized_path}",
        tuple(sorted(r.query_params.keys())),
        r.content_type,
        body_keys,
        r.auth_level,
    )


def merge(records: Iterable[RequestRecord]) -> list[RequestRecord]:
    """Dedup by `record_key`, keeping the first-seen record for each shape."""
    seen: dict[tuple, RequestRecord] = {}
    for r in records:
        key = record_key(r)
        if key not in seen:
            seen[key] = r
    return list(seen.values())


def injection_points(r: RequestRecord) -> list[tuple[str, str]]:
    """(inject_at, name) pairs for every surface this record exposes — the same
    `inject_at` vocabulary as `agent/battery/schema.py`'s `Send`: param | path |
    header | body."""
    points: list[tuple[str, str]] = []
    for name in r.query_params:
        points.append(("param", name))
    for name in r.path_params:
        points.append(("path", name))
    for name in r.headers:
        if name.lower() == "content-type":
            continue
        points.append(("header", name))
    if r.body_shape:
        for name in r.body_shape:
            points.append(("body", name))
    return points
