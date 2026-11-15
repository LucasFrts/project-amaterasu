"""The request record and the corpus (Task 1,
docs/superpowers/plans/2026-10-24-request-corpus-pipeline.md).

A corpus entry is a `RequestRecord` — a parameterized HTTP *request*, not a URL
string — because battery templates (`agent/battery/schema.py`'s `Send`) already
support `inject_at: param|path|header|body` and a GET-query-only corpus cannot
reach JSON bodies, headers or path segments. This module is pure: no network, no
`send_fn`, no scope gate. Downstream stages (probe, battery) inject those seams
themselves.

Two hard invariants, each pinned by a test in `agent/tests/test_corpus.py`:

1. **No captured user data survives into a record.** `body_shape` keeps only
   the *keys* (dotted paths for nested JSON) of a body, mapped to a type NAME,
   never a value. `headers` keeps only a vetted set of header NAMES (never a
   captured value) — credential headers (Cookie, Authorization, Set-Cookie,
   CSRF/XSRF/API-key/access-token headers) and a captured `Host` are dropped
   entirely at construction, never stored and never offered as an injection
   point sourced from a real capture (Host/X-Forwarded-Host are still offered
   as *synthesized* points — see `injection_points` — because that probe never
   needs the captured value). `query_params` values go through the same
   secret-redaction `agent/crawl.py` already uses for the exact same reason
   (`_redact_query_creds`/`_looks_secret`/`REDACT_QUERY_KEYS`).
2. **Path-id normalization is the one `agent/crawl.py` already uses**
   (`_is_id_segment`/`normalize_path`: digits, UUID, or a 16+ char hex token,
   the same `:id` placeholder spelling) — never a diverging re-implementation,
   per the plan's "extend, don't rebuild" constraint. `record_key` dedups on
   it; the record's own `path_params` instead keys each id segment
   *positionally* (`"path:<segment-index>"`) so a consumer (the battery
   executor) can address exactly which path segment to substitute, without
   colliding with a literal `:id` segment some source (JS-bundle mining,
   unresolved route templates) may hand in verbatim.

A third, narrower rule: a capture carrying a method-override header
(`X-HTTP-Method-Override` / `X-Method-Override` / `X-HTTP-Method`) is refused
outright (`from_capture` returns `None`) rather than silently stripped — the
same "refuse, don't silently strip" rule `agent/replay.py:probe_many` applies
to the same header family, because a silent strip would hide a wire-level
method the record's own `.method` field no longer reflects.

`from_url`/`from_capture` never raise on malformed input — a per-record
builder failure is a refused record (`None`), never an aborted batch; `merge`
skips `None`/unbuildable entries (optionally counted via `stats`) so one
hostile line from an attacker-plantable source (gau/waybackurls/katana output,
a browser capture) cannot zero out an entire host's corpus.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Iterable
from urllib.parse import parse_qsl, urlparse

from amaterasu.agent.config import REDACT_QUERY_KEYS
from amaterasu.agent.crawl import _is_id_segment, _looks_secret, normalize_path

# ── auth_level vocabulary — aligned with the rest of the repo ("unauth"/
# "authed", e.g. orchestrator.py, auth_hunt.py, host_budget.py, replay.py),
# never the "anon" spelling this module used before ── ─────────────────────
AUTH_UNAUTH = "unauth"
AUTH_AUTHED = "authed"
_AUTH_LEVEL_ALIASES = {"anon": AUTH_UNAUTH, "unauth": AUTH_UNAUTH, "authed": AUTH_AUTHED}

# ── headers never stored, in any form (name OR value) ───────────────────────
# Cookie/Authorization/Set-Cookie/CSRF-XSRF/API-key/access-token: a live
# session credential. Host: a destination the record's own `.url` already
# states; storing a captured Host (and, worse, offering it as a captured
# injection point) would let a record carry an unaudited destination the
# scope gate never saw (only `.url` is scope-checked downstream).
_CREDENTIAL_HEADERS = frozenset({
    "cookie", "set-cookie", "authorization", "x-csrf-token", "x-xsrf-token",
    "x-auth-token", "x-api-key", "x-access-token",
})
_HOST_HEADER = "host"

# A capture carrying one of these is refused outright (see module docstring).
_METHOD_OVERRIDE_HEADERS = frozenset({
    "x-http-method-override", "x-method-override", "x-http-method",
})

# Hop-by-hop / content-negotiation / client-fingerprint headers: real transport
# noise on every browser capture, never an app-level injection surface, and
# the exact inflation vector that let one ordinary capture emit dozens of
# header injection points. Never stored, never offered.
_TRANSPORT_HEADERS = frozenset({
    "connection", "te", "pragma", "upgrade", "proxy-authenticate",
    "proxy-authorization", "trailer", "transfer-encoding",
    "content-length", "accept", "accept-encoding", "accept-language",
    "cache-control", "dnt", "user-agent",
    "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site", "sec-fetch-user",
    "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
})
# content-type is parsed into its own field and dropped from `headers`.
_CONTENT_TYPE_HEADER = "content-type"

_ALWAYS_DENY_HEADERS = (_CREDENTIAL_HEADERS | _TRANSPORT_HEADERS
                        | {_HOST_HEADER, _CONTENT_TYPE_HEADER})

# Explicit allowlist of header NAMES worth offering as an injection point —
# the routing/identity-spoof family that actually produces reportable bugs
# (host-header injection, cache poisoning, SSRF-via-header, access-control
# bypass via a trusted-proxy header) — plus any custom `X-` header a capture
# actually carried (and isn't already denied above).
_INJECTABLE_HEADER_ALLOW = frozenset({
    "referer", "origin", "x-forwarded-for", "x-forwarded-host",
    "x-forwarded-proto", "x-forwarded-server", "x-forwarded-port",
    "x-original-url", "x-rewrite-url",
})
# Synthesized regardless of whether the capture carried them — the
# routing-header family a corpus-less probe can still test safely.
_SYNTHESIZED_HEADER_POINTS = ("Host", "X-Forwarded-Host")
# Safety cap on the header-point tail only (not CORPUS_BUDGET_PER_HOST /
# BATTERY_SCENARIO_BUDGET — this bounds one record's OWN fan-out before it
# ever reaches a budget, so an 18-header capture can't alone crowd a host's
# whole allocation). Not a quota raise/lower call; a brand-new, narrower cap.
MAX_HEADER_POINTS_PER_RECORD = 6


@dataclass
class RequestRecord:
    """One parameterized HTTP request surfaced by recon/crawl/archive mining.

    `path_params` and `query_params` map name -> example value (the corpus
    keeps one example value per shape, for probing and for substituting back
    into a request); `body_shape` maps a (dotted, for nested JSON) field path
    -> its type NAME — never the value itself. `headers` maps a vetted header
    NAME -> "" (never a captured value — see module docstring invariant 1).
    """

    method: str
    url: str
    path_params: dict = field(default_factory=dict)
    query_params: dict = field(default_factory=dict)
    headers: dict = field(default_factory=dict)
    content_type: str | None = None
    body_shape: dict | None = None
    auth_level: str = AUTH_UNAUTH
    source: str = ""
    last_seen: str | None = None
    # True only for a `from_capture`-built record (crawl/replay/browser) —
    # `from_url` (bare archive/content-discovery URL, no capture context at
    # all) leaves this False. `injection_points` uses it to gate the
    # synthesized Host/X-Forwarded-Host points: those exist to cover a real
    # capture's missing header surface (finding re: header-injection gap),
    # not to double every bare archive URL's point count for no capture-side
    # reason.
    captured: bool = False


# ── path-id normalization: delegate to agent/crawl.py, don't re-derive ──────

def _path_injection_params(path: str) -> dict:
    """Positional id-segment map for executor substitution:
    `"path:<segment-index>"` -> the concrete example value captured at that
    segment. Positional (not the bare `:id` placeholder `crawl.normalize_path`
    emits) so two id segments in one path don't collide and so this can never
    be confused with a literal `:id` segment a source handed in verbatim."""
    if not path:
        return {}
    out: dict[str, str] = {}
    for idx, seg in enumerate(path.split("/")):
        if _is_id_segment(seg):
            out[f"path:{idx}"] = seg
    return out


def _redact_query_value(name: str, value: str) -> str:
    if value and (name.lower() in REDACT_QUERY_KEYS or _looks_secret(value)):
        return "<redacted>"
    return value


# ── body shape: key/type map, by content-type, never values ─────────────────

def _flatten_json_shape(body: dict, prefix: str = "") -> dict:
    out: dict[str, str] = {}
    for k, v in body.items():
        key = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict):
            out.update(_flatten_json_shape(v, key))
        else:
            out[key] = type(v).__name__
    return out


def _json_shape(parsed) -> dict | None:
    """Dotted key -> type-name map. A top-level JSON array takes the shape of
    its first object element (per-element fields, not an array type)."""
    if isinstance(parsed, dict):
        return _flatten_json_shape(parsed) or None
    if isinstance(parsed, list):
        for el in parsed:
            if isinstance(el, dict):
                return _flatten_json_shape(el) or None
        return None
    return None


_MULTIPART_NAME = re.compile(r'name="([^"]+)"')
_XML_TAG = re.compile(r"<([A-Za-z_][\w.\-]*)[\s>/]")


def _urlencoded_shape(body: str) -> dict | None:
    pairs = parse_qsl(body, keep_blank_values=True)
    return {k: "str" for k, _ in pairs} or None


def _multipart_shape(body: str) -> dict | None:
    names = _MULTIPART_NAME.findall(body)
    return {n: "str" for n in names} or None


def _xml_shape(body: str) -> dict | None:
    tags = sorted(set(_XML_TAG.findall(body)))
    return {t: "str" for t in tags} or None


def _body_shape_for(content_type: str | None, body) -> dict | None:
    """Parse by content-type, not by "does json.loads succeed" — a
    form-urlencoded, multipart or XML body each has real injection surface
    (field/element names) that a JSON-only parser drops entirely."""
    ct = (content_type or "").lower()
    try:
        if "x-www-form-urlencoded" in ct:
            return _urlencoded_shape(body) if isinstance(body, str) else None
        if "multipart/form-data" in ct:
            return _multipart_shape(body) if isinstance(body, str) else None
        if "xml" in ct:
            return _xml_shape(body) if isinstance(body, str) else None
        # json content-type, or no/unknown content-type (common on a capture
        # that omitted it) — try JSON, since that is the common case left.
        parsed = body
        if isinstance(body, str):
            parsed = json.loads(body)
        return _json_shape(parsed)
    except (ValueError, TypeError):
        return None


# R8 (request-corpus-pipeline plan, KILL): `skeleton_value`/
# `build_body_skeleton` were deleted here -- feature-complete, their own
# tests, but zero callers reachable from `run()`/the CLI. They exist to
# rebuild a captured body for an `inject_at: body` battery scenario, which
# is structurally unreachable today: the corpus stage runs inside
# `_phase_battery`, which the phase machine executes BEFORE
# `crawl`/`auth_hunt`/`replay` ever capture a real request body, so there is
# nothing for `from_capture` to carry a `body_shape` from in production (see
# docs/superpowers/plans/2026-10-24-request-corpus-pipeline.md's R8 section
# for the full deferral -- moving the corpus build past capture is a later
# plan's decision, not this one's). `from_capture`/`body_shape`/the header
# allowlist stay: they are the record abstraction itself and cost nothing to
# keep, even unreachable.


# ── header vetting: allowlisted names only, never a captured value ──────────

def _vet_headers(raw_headers: dict) -> tuple[dict, bool]:
    """Returns (stored_headers, had_credential_evidence). `stored_headers`
    carries only a vetted set of header NAMES, each mapped to "" — never a
    captured value, per the module's first invariant. Credential-header
    PRESENCE (not value) is reported back so `auth_level` can be derived from
    real evidence instead of defaulted."""
    had_credential = False
    stored: dict[str, str] = {}
    for name in raw_headers:
        lk = name.lower()
        if lk in _CREDENTIAL_HEADERS:
            had_credential = True
            continue
        if lk in _ALWAYS_DENY_HEADERS:
            continue
        stored[name] = ""
    return stored, had_credential


def _derive_auth_level(cap: dict, had_credential: bool) -> str:
    explicit = cap.get("auth_level")
    if explicit is not None:
        normalized = _AUTH_LEVEL_ALIASES.get(str(explicit).lower())
        if normalized is not None:
            return normalized
        # An unrecognized value never silently becomes a false "unauth"
        # claim — fall through to evidence-derived instead.
    return AUTH_AUTHED if had_credential else AUTH_UNAUTH


def from_url(url: str, *, method: str = "GET", source: str) -> RequestRecord | None:
    """Build a record from a bare URL (archive/content-discovery sources: gau,
    katana, waybackurls — GET, query-string params only, no body/headers).
    Never raises: malformed input (e.g. an unparseable IPv6-bracket URL) is a
    refused record (`None`), not an aborted batch — see module docstring."""
    try:
        parsed = urlparse(url)
        query_params = {
            k: _redact_query_value(k, v)
            for k, v in parse_qsl(parsed.query, keep_blank_values=True)
        }
        path_params = _path_injection_params(parsed.path)
        base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        return RequestRecord(
            method=str(method).upper(),
            url=base_url,
            path_params=path_params,
            query_params=query_params,
            source=source,
        )
    except (ValueError, TypeError, AttributeError):
        return None


def from_capture(cap: dict, *, source: str) -> RequestRecord | None:
    """Build a record from a captured request dict (crawl/replay/browser
    shape: method, url, headers, body — body may be a JSON string or an
    already-parsed dict). Never raises — see module docstring."""
    try:
        if not isinstance(cap, dict):
            return None
        url = cap.get("url")
        if not isinstance(url, str) or not url:
            return None
        parsed = urlparse(url)

        raw_headers = cap.get("headers") or {}
        if not isinstance(raw_headers, dict):
            return None
        if not all(isinstance(k, str) for k in raw_headers):
            return None
        if any(k.lower() in _METHOD_OVERRIDE_HEADERS for k in raw_headers):
            # Refuse, don't silently strip — same rule agent/replay.py's
            # probe_many applies to this exact header family.
            return None

        method = str(cap.get("method", "GET")).upper()
        query_params = {
            k: _redact_query_value(k, v)
            for k, v in parse_qsl(parsed.query, keep_blank_values=True)
        }
        path_params = _path_injection_params(parsed.path)
        base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

        content_type = None
        for k, v in raw_headers.items():
            if k.lower() == _CONTENT_TYPE_HEADER:
                content_type = v
                break

        headers, had_credential = _vet_headers(raw_headers)

        # A caller that already reduced the body to a shape (e.g. explore_bot's
        # body capture, which NEVER persists a raw body for privacy) passes
        # `body_shape` directly; only derive from a raw `body` when no shape is
        # given. A pre-derived shape must be a dict of keys->type-names.
        pre_shape = cap.get("body_shape")
        body_shape = (pre_shape if isinstance(pre_shape, dict) and pre_shape
                      else _body_shape_for(content_type, cap.get("body")))
        auth_level = _derive_auth_level(cap, had_credential)

        last_seen = cap.get("last_seen")
        if last_seen is not None and not isinstance(last_seen, str):
            last_seen = None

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
            last_seen=last_seen,
            captured=True,
        )
    except (ValueError, TypeError, AttributeError):
        return None


def record_key(r: RequestRecord) -> tuple:
    """Dedup key: same endpoint + same injection shape collapse, regardless of
    the concrete values the corpus happened to capture. Path-id normalization
    is `agent/crawl.py:normalize_path` — the same digits/UUID/16+-char-hex
    rule and the same `:id` placeholder spelling used everywhere else in this
    repo, not a diverging local re-implementation."""
    parsed = urlparse(r.url)
    normalized_path = normalize_path(parsed.path)
    query_keys = tuple(sorted(str(k) for k in r.query_params.keys()))
    body_keys = tuple(sorted(str(k) for k in (r.body_shape or {}).keys()))
    return (
        r.method,
        f"{parsed.scheme}://{parsed.netloc}{normalized_path}",
        query_keys,
        r.content_type,
        body_keys,
        r.auth_level,
    )


def _is_literal_template_path(url: str) -> bool:
    """True when the path still carries a literal, unresolved `:id`-shaped
    template segment (e.g. straight from JS-bundle mining) rather than a
    concrete example value — used only to prefer the concrete record on a
    merge collision, never to decide dedup identity (that stays `record_key`,
    which normalizes both forms to the same thing on purpose)."""
    try:
        path = urlparse(url).path
    except ValueError:
        return False
    return any(seg == ":id" for seg in path.split("/"))


def _richness(r: RequestRecord) -> tuple:
    """Higher sorts better. Prefers a capture (body/headers/path evidence)
    over a bare archive URL, an authed record over an anon-looking one, a
    concrete example value over a literal unresolved template segment, and —
    last, as a deterministic tiebreak — a newer `last_seen`."""
    return (
        1 if r.body_shape else 0,
        1 if r.headers else 0,
        1 if r.auth_level == AUTH_AUTHED else 0,
        1 if r.captured else 0,
        0 if _is_literal_template_path(r.url) else 1,
        r.last_seen or "",
    )


def merge(records: Iterable[RequestRecord | None], *, stats: dict | None = None) -> list[RequestRecord]:
    """Dedup by `record_key`. On a collision, keeps the richer record's own
    scalar fields (never "first wins" — see module docstring/review finding on
    harvest-order dependence) and UNIONS `headers`/`query_params`/`body_shape`
    across every record that shared the key, so a header or body field a
    less-rich record alone carried is never silently dropped.

    Tolerant of a `None` entry (a refused `from_url`/`from_capture` result) —
    skipped, never raised on. `stats`, when given, is filled in place with
    `skipped` (None entries) and `merged` (collisions folded into one record)
    counts, so a truncating stage stays distinguishable from an empty one."""
    groups: dict[tuple, list[RequestRecord]] = {}
    order: list[tuple] = []
    skipped = 0
    for r in records or []:
        if r is None:
            skipped += 1
            continue
        try:
            key = record_key(r)
        except (ValueError, TypeError, AttributeError):
            skipped += 1
            continue
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(r)

    merged_extra = 0
    out: list[RequestRecord] = []
    for key in order:
        group = groups[key]
        if len(group) == 1:
            # No collision: keep the original object (identity-preserving —
            # some consumers key off `is`, e.g. a refused-record test).
            out.append(group[0])
            continue
        merged_extra += len(group) - 1
        best = max(group, key=_richness)
        headers = dict(best.headers)
        query_params = dict(best.query_params)
        body_shape = dict(best.body_shape) if best.body_shape else None
        for other in group:
            if other is best:
                continue
            headers.update(other.headers)
            query_params.update(other.query_params)
            if other.body_shape:
                body_shape = dict(body_shape or {})
                body_shape.update(other.body_shape)
        out.append(RequestRecord(
            method=best.method, url=best.url, path_params=dict(best.path_params),
            query_params=query_params, headers=headers, content_type=best.content_type,
            body_shape=body_shape, auth_level=best.auth_level, source=best.source,
            last_seen=best.last_seen, captured=any(g.captured for g in group),
        ))

    if stats is not None:
        stats["skipped"] = skipped
        stats["merged"] = merged_extra
    return out


def injection_points(r: RequestRecord) -> list[tuple[str, str]]:
    """(inject_at, name) pairs for every surface this record exposes — the
    same `inject_at` vocabulary as `agent/battery/schema.py`'s `Send`: param |
    path | header | body.

    Header points are an explicit ALLOWLIST (routing/identity-spoof headers
    + any custom captured `X-` header), never every transport/negotiation/
    credential header a browser capture happens to carry — see
    `_ALWAYS_DENY_HEADERS`/`_INJECTABLE_HEADER_ALLOW`. `Host`/`X-Forwarded-
    Host` are always offered (synthesized), even for a bare archive URL with
    no captured headers at all, since that probe needs no captured value.
    The header tail is capped at `MAX_HEADER_POINTS_PER_RECORD` so one
    many-header capture cannot alone dominate a host's ranked-corpus budget.
    """
    points: list[tuple[str, str]] = []
    for name in r.query_params:
        points.append(("param", name))
    for name in r.path_params:
        points.append(("path", name))
    if r.body_shape:
        for name in r.body_shape:
            points.append(("body", name))

    header_names: list[str] = []
    seen_lower: set[str] = set()
    for name in r.headers:
        lk = name.lower()
        if lk in seen_lower or lk in _ALWAYS_DENY_HEADERS:
            continue
        if lk in _INJECTABLE_HEADER_ALLOW or lk.startswith("x-"):
            seen_lower.add(lk)
            header_names.append(name)
    # Synthesized regardless of the deny list above AND regardless of
    # `captured`: these carry no captured value at all (they're probe-time
    # placeholders), so the "never store a captured Host" rule that denies
    # Host as a STORED header doesn't apply to offering it as a synthesized
    # point -- and a record with no captured headers has nothing to deny in
    # the first place. Gating them on `r.captured` (the bug through
    # 2026-11-04) meant a bare harvested URL with no params and no body
    # expanded to ZERO injection points, so every katana/gau/waybackurls/ffuf
    # record contributed nothing to `rank_corpus` and the battery ran with an
    # empty corpus. Pinned by
    # `test_harvested_url_still_offers_the_synthesized_host_header_points`.
    for name in _SYNTHESIZED_HEADER_POINTS:
        lk = name.lower()
        if lk not in seen_lower:
            seen_lower.add(lk)
            header_names.append(name)
    for name in header_names[:MAX_HEADER_POINTS_PER_RECORD]:
        points.append(("header", name))
    return points
