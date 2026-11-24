"""JS-bundle API-catalog miner (recon surface-expansion).

A hunter that maps the API only from observed live SPA traffic sees a small
slice of the real surface (on stripchat: 19 of 365 endpoints, and never the
separate `ext.stripchat.com` backend). This module mines the API endpoint
TEMPLATES straight out of the JS bundles — the service definitions the client
compiles in — so the worklist covers what the app *can* call, not just what it
happened to call while we watched.

Deterministic + pure. The one integration seam (`body_fn`, which fetches a
bundle over egress) is injected, so tests never touch the network. Fail-open:
a bundle that won't fetch or parse is skipped, never raised.

Pairs with `crawl.collect_js_bundles` (which already lists in-scope bundle URLs
from the browser, even on a 403 host) and the leaklens secret scan — same
bundles, this adds the endpoint catalog leaklens doesn't produce.
"""
from __future__ import annotations

import os
import re
from collections.abc import Iterable
from urllib.parse import urljoin, urlparse

from amaterasu.agent import config, lead_concretize
from amaterasu.agent.endpoint_matrix import endpoint_vuln_classes, is_sensitive

# service-definition forms the bundlers emit:
#   {path:`/x/${id}/y`,method:"GET"}   {path:"/x",method:"POST"}
_PATH_METHOD = re.compile(
    r"""path:\s*(?P<q>[`"'])(?P<path>/[^`"']+?)(?P=q)\s*,\s*method:\s*["'](?P<method>[A-Z]+)["']"""
)
#   e.get(`/x/${id}`)   client.post("/x", body)   this.http.get(this.host+"/x")
# The `[^)]*?` tolerates a base-URL concat prefix (`base+`, `${host}/`) that every
# Angular/React/Vue bundle emits — the http verb arg is rarely a bare quoted path.
_VERB_CALL = re.compile(
    r"""\.(?P<method>get|post|put|delete|patch)\([^)]*?(?P<q>[`"'])(?P<path>/[^`"']+?)(?P=q)"""
)
#   .verb(base+"/path?a=&b=") — capture the query string so params survive
_VERB_QUERY = re.compile(
    r"""\.(?:get|post|put|delete|patch)\([^)]*?['"`](?P<path>/[^'"`?]+)\?(?P<qs>[^'"`]+)['"`]""")
#   Bare API-route string constants ("/api/Feedbacks", "/rest/products") a generic
#   CRUD wrapper consumes with no verb at the call site. Restricted to real API
#   roots so client routes ("/administration") and assets ("/x.png") are excluded.
_API_LITERAL = re.compile(
    r"""(?P<q>[`"'])(?P<path>/(?:api|rest|graphql|internal|services?|gateway|v\d+)\b[^`"']*)(?P=q)"""
)

# a param placeholder in any of the forms a bundle/spec uses -> {id}
_PARAM = re.compile(r"\$\{[^}]+\}|\{[^}]+\}|:[A-Za-z_][A-Za-z0-9_]*")

_SEARCH_HINT = ("search", "find", "query", "lookup", "list", "filter")
_STATE_VERBS = {"POST", "PUT", "PATCH"}
_QKEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_\-]*$")

_SCRIPT_SRC = re.compile(r"""<script[^>]*\bsrc=["']([^"']+)["']""", re.I)


def normalize_path(path: str) -> str:
    """Collapse every param placeholder to `{id}`, drop query + trailing slash.
    `/users/${t}/x`, `/users/:userId/x`, `/users/{userId}/x` all -> `/users/{id}/x`."""
    p = (path or "").split("?", 1)[0].split("#", 1)[0]
    p = _PARAM.sub("{id}", p)
    if len(p) > 1:
        p = p.rstrip("/")
    return p


def mine_endpoints(js_text: str) -> set[tuple[str, str]]:
    """Every (METHOD, normalized-path) endpoint template defined in one bundle."""
    out: set[tuple[str, str]] = set()
    for m in _PATH_METHOD.finditer(js_text or ""):
        out.add((m.group("method").upper(), normalize_path(m.group("path"))))
    for m in _VERB_CALL.finditer(js_text or ""):
        out.add((m.group("method").upper(), normalize_path(m.group("path"))))
    for m in _API_LITERAL.finditer(js_text or ""):
        # method unknown at a bare literal — default GET (the hunter probes other verbs)
        out.add(("GET", normalize_path(m.group("path"))))
    return out


# ── request-body field-name mining (IIV body_shape feed) ──────────────────────
# SPAs construct the request body they POST/PUT/PATCH directly in client JS
# (`http.post(url, {comment, rating, UserId})`). `build_catalog` historically
# emitted only a `body` sentinel param for a state-changing endpoint — never the
# field NAMES. The improper-input-validation battery templates
# (agent/battery/templates/improper-input-validation/*.yaml) can only bind to an
# endpoint with an observed `body_shape` (loader._iv_can_bind); on a real SPA
# that neither explore_bot captured a form POST for nor exposes an OpenAPI spec,
# that body_shape never exists and the whole IIV class is inert. These functions
# recover the top-level field NAMES straight from the bundle (never a value —
# the keys only) so the IIV templates bind at recon time, deterministically.
#
# FP-safety: this produces LEADS, never findings. A mined body_shape feeds the
# unchanged `invalid-accepted` oracle + shared WriteLedger; a wrong/incomplete
# shape merely fails to confirm (its baseline/invalid write is rejected or the
# structural confirm misses), never mints a false positive. Writes stay bounded
# by BATTERY_MAX_WRITES_PER_RUN.

# a `.post(` / `.put(` / `.patch(` call site (the http verbs that carry a body)
_BODY_VERB_CALL = re.compile(r"\.(?P<method>post|put|patch)\s*\(", re.I)
# a plain quoted API path inside a call-arg (not a backtick-only template URL)
_QUOTED_PATH = re.compile(r"""['"`](?P<path>/[^'"`]+?)['"`]""")
# a plausible JSON body field-name token (never a computed/`[x]` or method key)
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
# Generic numeric field-name leaves — the SAME money/quantity/rating vocabulary
# the negative-zero template name-hints on, plus a few universal numerics. A
# body field whose name is one of these is typed `int` so the negative-zero IIV
# template (which binds ONLY to an int/float field) can fire on it; every other
# field defaults to `str` (empty-required / privileged-field bind on those).
# Deliberately generic REST vocabulary — no target-specific names.
_NUMERIC_LEAF_HINTS = frozenset({
    "rating", "amount", "quantity", "qty", "price", "total", "score", "count",
    "balance", "value", "number", "num", "age", "stars", "stock", "points",
    "level", "limit", "offset",
})


def _infer_body_field_type(field: str) -> str:
    """Best-effort type NAME for a mined body field (values are unknown at a JS
    call-site). Numeric-named leaves -> `int` (unlocks the negative-zero
    template); everything else -> `str` (empty-required / privileged-field)."""
    return "int" if field.lower() in _NUMERIC_LEAF_HINTS else "str"


def _split_top_level(s: str, sep: str) -> list[str]:
    """Split `s` on `sep` chars at bracket-depth 0 and outside any string
    literal (`'..'`, `".."`, `` `..` ``). Escapes are honored; a backtick
    template literal (incl. its `${…}`) is treated as one opaque string, which
    is safe here because the keys we extract are always OUTSIDE string quotes
    (a quoted key `"UserId":` splits at the top-level `:`, the quotes stripped
    after)."""
    out: list[str] = []
    buf: list[str] = []
    depth = 0
    quote: str | None = None
    i, n = 0, len(s or "")
    while i < n:
        c = s[i]
        if quote is not None:
            buf.append(c)
            if c == "\\" and i + 1 < n:
                buf.append(s[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in "'\"`":
            quote = c
            buf.append(c)
        elif c in "([{":
            depth += 1
            buf.append(c)
        elif c in ")]}":
            depth -= 1
            buf.append(c)
        elif c == sep and depth == 0:
            out.append("".join(buf))
            buf = []
        else:
            buf.append(c)
        i += 1
    out.append("".join(buf))
    return out


def _bracket_body(s: str, open_idx: int, *, cap: int = 20000) -> str | None:
    """Substring strictly inside the bracket at `s[open_idx]` (one of `([{`)
    and its string-aware matching close. None if unbalanced within `cap`
    chars (a pathological/minified-blob guard)."""
    if open_idx < 0 or open_idx >= len(s) or s[open_idx] not in "([{":
        return None
    depth = 0
    quote: str | None = None
    start = open_idx + 1
    i, n = open_idx, min(len(s), open_idx + cap)
    while i < n:
        c = s[i]
        if quote is not None:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in "'\"`":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return s[start:i]
        i += 1
    return None


def _object_top_keys(obj_inner: str) -> list[str]:
    """Ordered, unique top-level keys of an object literal's INNER text (no
    outer braces). Handles `k:v`, quoted `"k":v`, and ES6 shorthand `{k}`;
    skips spreads (`...x`), computed keys (`[x]:`) and methods."""
    keys: list[str] = []
    for piece in _split_top_level(obj_inner, ","):
        p = piece.strip()
        if not p or p.startswith("..."):
            continue
        head = _split_top_level(p, ":")[0].strip().strip("'\"`").strip()
        if _IDENT.match(head) and head not in keys:
            keys.append(head)
    return keys


def mine_body_shapes(js_text: str) -> dict[tuple[str, str], dict[str, str]]:
    """`(METHOD, normalized-path) -> {field_name: type_name}` for every
    state-changing call site in one bundle whose request body is an inline
    object literal with a resolvable quoted path. Pure; no I/O. Field VALUES
    are never read — only the key names (and a name-hinted type)."""
    out: dict[tuple[str, str], dict[str, str]] = {}
    text = js_text or ""
    for m in _BODY_VERB_CALL.finditer(text):
        method = m.group("method").upper()
        args = _bracket_body(text, m.end() - 1)
        if not args:
            continue
        path: str | None = None
        keys: list[str] | None = None
        for piece in _split_top_level(args, ","):
            if path is None:
                pm = _QUOTED_PATH.search(piece)
                # a backtick-only template URL has no plain `/path` literal
                if pm and ("'" in piece or '"' in piece):
                    path = pm.group("path")
            if keys is None:
                ps = piece.strip()
                if ps.startswith("{"):
                    inner = _bracket_body(piece, piece.index("{"))
                    if inner is not None:
                        k = _object_top_keys(inner)
                        if k:
                            keys = k
        if path is None or not keys:
            continue
        bucket = out.setdefault((method, normalize_path(path)), {})
        for f in keys:
            bucket.setdefault(f, _infer_body_field_type(f))
    return out


def _param_names(qs: str) -> list[str]:
    """Static param keys from a query string, dropping `${…}`/`{…}` template noise."""
    names: list[str] = []
    for kv in re.split(r"[&;]", qs or ""):
        key = kv.split("=", 1)[0]
        key = re.sub(r"\$\{[^}]*\}|\{[^}]*\}", "", key).strip()
        if key and _QKEY.match(key) and key not in names:
            names.append(key)
    return names


def extract_query_params(js_text: str) -> dict[str, list[str]]:
    """Normalized-path -> ordered unique query keys the SPA appends at call-sites."""
    out: dict[str, list[str]] = {}
    for m in _VERB_QUERY.finditer(js_text or ""):
        path = normalize_path(m.group("path"))
        bucket = out.setdefault(path, [])
        for p in _param_names(m.group("qs")):
            if p not in bucket:
                bucket.append(p)
    return out


def infer_params(method: str, path: str) -> list[str]:
    """Fallback params when no literal query is visible: `{id}` path -> id; a
    search/list path -> the conventional `q`; a POST/PUT/PATCH -> a `body` sentinel
    so body-injection classes still get a lead."""
    lp = (path or "").lower()
    params: list[str] = []
    if "{id}" in lp:
        params.append("id")
    if any(h in lp for h in _SEARCH_HINT):
        params.append("q")
    if not params and (method or "GET").upper() in _STATE_VERBS:
        params.append("body")
    return params


# bundle SCA: a small, versioned table of well-known library version-signature
# regexes (the same handful retire.js tracks) — deliberately narrow, not a full
# port. Each regex's first capture group is the semver-ish version string.
_LIB_VERSION_PATTERNS: tuple[tuple[str, re.Pattern], ...] = (
    ("jquery", re.compile(r"""jQuery\s+v(\d+\.\d+\.\d+)""")),
    ("angular", re.compile(r"""angular\.version\s*=\s*\{[^}]*?full:\s*["'](\d+\.\d+\.\d+)["']""")),
    ("lodash", re.compile(r"""Lodash\s*<(\d+\.\d+\.\d+)>""")),
    ("moment", re.compile(r"""moment\.version\s*=\s*["'](\d+\.\d+\.\d+)["']""")),
    ("react", re.compile(r"""React\s+v(\d+\.\d+\.\d+)""")),
    ("vue", re.compile(r"""Vue\.version\s*=\s*['"](\d+\.\d+\.\d+)['"]""")),
)


def mine_library_versions(bundle_text: str) -> dict[str, str]:
    """Bundle SCA: match a bundle's text against a small table of well-known
    JS library version-signature regexes (jQuery, Angular, Lodash, Moment,
    React, Vue). Returns `{library: version}` for every match; a bundle with
    no recognizable signature returns `{}`. Pure, no I/O."""
    out: dict[str, str] = {}
    text = bundle_text or ""
    for name, pattern in _LIB_VERSION_PATTERNS:
        m = pattern.search(text)
        if m:
            out[name] = m.group(1)
    return out


def discover_api_hosts(js_text: str) -> set[str]:
    """Hosts that serve an API in this bundle — any absolute URL whose path starts
    with `/api`. Surfaces separate backends (e.g. ext.stripchat.com) the SPA
    traffic never revealed. CDN/asset hosts (no /api) are ignored."""
    out: set[str] = set()
    for m in re.finditer(r"""https?://[A-Za-z0-9.\-]+/api[A-Za-z0-9./\-_]*""", js_text or ""):
        host = urlparse(m.group(0)).hostname
        if host:
            out.add(host)
    return out


def extract_script_srcs(html: str) -> list[str]:
    """`src` of every <script src=...> in first-seen order (inline scripts skipped)."""
    seen: set[str] = set()
    out: list[str] = []
    for src in _SCRIPT_SRC.findall(html or ""):
        if src and src not in seen:
            seen.add(src)
            out.append(src)
    return out


def build_catalog(js_texts: Iterable[str]) -> list[dict]:
    """Aggregate endpoint templates across bundles into a sorted, deduped catalog:
    `[{method, path, sensitive, params}]`, ordered by path then method. `params` are
    the literal query keys seen at call-sites, or an inferred fallback."""
    texts = list(js_texts)
    eps: set[tuple[str, str]] = set()
    qparams: dict[str, list[str]] = {}
    body_shapes: dict[tuple[str, str], dict[str, str]] = {}
    for txt in texts:
        eps |= mine_endpoints(txt)
        for path, ps in extract_query_params(txt).items():
            bucket = qparams.setdefault(path, [])
            for p in ps:
                if p not in bucket:
                    bucket.append(p)
        # union the mined request-body field names across every bundle
        for key, shape in mine_body_shapes(txt).items():
            dest = body_shapes.setdefault(key, {})
            for f, t in shape.items():
                dest.setdefault(f, t)
    out = []
    for path, meth in sorted((p, m) for (m, p) in eps):
        params = qparams.get(path) or infer_params(meth, path)
        entry = {"method": meth, "path": path,
                 "sensitive": is_sensitive(path), "params": params}
        # Attach the mined request-body field names (feeds the IIV battery's
        # deterministic body source) ONLY when JS actually revealed them — a
        # state-changing endpoint with no inline object-literal body carries no
        # `body_shape` key at all, preserving the pre-existing catalog contract.
        bs = body_shapes.get((meth, path))
        if bs:
            entry["body_shape"] = dict(bs)
        out.append(entry)
    return out


def mine_bundles(bundle_urls: list[str], *, body_fn) -> dict:
    """Fetch each bundle (`body_fn(url)->js text`, over egress) and mine it.
    Fail-open per bundle. Returns `{catalog, hosts, scanned, failed, js_libs}` —
    `js_libs` is the bundle-SCA library/version map aggregated across every
    fetched bundle (`mine_library_versions`), first-match-wins per library."""
    texts: list[str] = []
    hosts: set[str] = set()
    scanned = failed = 0
    for url in bundle_urls or []:
        try:
            txt = body_fn(url) or ""
        except Exception:
            failed += 1
            continue
        scanned += 1
        texts.append(txt)
        hosts |= discover_api_hosts(txt)
    js_libs: dict[str, str] = {}
    for txt in texts:
        for name, version in mine_library_versions(txt).items():
            js_libs.setdefault(name, version)
    return {
        "catalog": build_catalog(texts),
        "hosts": sorted(hosts),
        "scanned": scanned,
        "failed": failed,
        "js_libs": js_libs,
    }


def mine_site(html: str, base: str, *, body_fn) -> dict:
    """Page HTML -> API catalog. Extract every `<script src>`, resolve relative
    srcs against `base`, fetch + mine each bundle over the injected `body_fn`.
    `base` may be a full base URL (`http://localhost:3000`, honoring a loopback /
    HTTP / nonstandard-port target) or a bare host (`stripchat.com` -> https://).
    Thin, testable orchestration over `extract_script_srcs`/`mine_bundles`."""
    srcs = [_resolve(s, base) for s in extract_script_srcs(html)]
    return mine_bundles(srcs, body_fn=body_fn)


# ── catalog -> ranked hunt surface ────────────────────────────────────────────

def _concrete_variants(url: str, instances, *,
                      method: str) -> list[tuple[str, str | None, str | None]]:
    """`[(url, id_source, concretized_id)]`. A templated `{id}` url expands to one concrete
    url per id (`lead_concretize`): `id_source` is "known" (captured id) or "micro_range"
    (fallback), `concretized_id` the id value itself. A url with no placeholder, or the
    kill switch off, passes through unchanged with `id_source=None` (the byte-identical
    pre-fix path)."""
    if not config.LEAD_CONCRETIZE_ENABLED or not lead_concretize.has_placeholder(url):
        return [(url, None, None)]
    known = lead_concretize.known_ids_for(url, instances or [], method=method)
    src = "known" if known else "micro_range"
    return [(u, src, idv) for u, idv in
            lead_concretize.concretize_with_ids(url, known_ids=known)]


def catalog_to_surface(catalog: list[dict], host: str, *, base_url: str | None = None,
                       instances: list[dict] | None = None) -> list[dict]:
    """Convert a mined catalog into ranked hunt surface items via the shared matrix.
    One item per (vuln_class, param) the endpoint exposes (capped per endpoint), so an
    endpoint's full vuln-class SET is hunted, not one class. A templated `{id}` url is
    concretized here, before dispatch (`lead_concretize`): one item per captured id from
    `instances` (`crawl.instances_to_endpoints` shape), else one per micro-range id. Each
    concretized item carries `seed={"concretized": True, "id_source": known|micro_range}`.
    URLs build against `base_url` (a full scheme://host[:port]); when omitted, `host`
    yields the internet default https://."""
    base = _as_base(base_url or host)
    out: list[dict] = []
    for e in catalog or []:
        path = e.get("path") or ""
        url = urljoin(base + "/", path.lstrip("/"))
        method = (e.get("method") or "GET").upper()
        ep = {"method": method, "path": path, "params": e.get("params") or [],
              "sensitive": e.get("sensitive"), "resource": path}
        variants = _concrete_variants(url, instances, method=method)
        for cls, param, tier, rank in endpoint_vuln_classes(ep):
            for vurl, src, idv in variants:
                item = {"url": vurl, "host": host, "param": param,
                        "vuln_class": cls, "impact_tier": tier, "rank_boost": rank,
                        "method": method, "resource": path,
                        "case": "js-catalog", "source": "js_api_miner"}
                if src is not None:
                    item["seed"] = {"concretized": True, "id_source": src,
                                    "concretized_id": idv}
                out.append(item)
    print(f"js-catalog matrix: {len(catalog or [])} endpoints -> {len(out)} leads")
    return out


# ── base resolution + fetch ───────────────────────────────────────────────────

_PROXY = os.environ.get("AMATERASU_BROWSER_PROXY", "http://127.0.0.1:8888")

_UA = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}


def _as_base(base_or_host: str) -> str:
    """A full base URL (`http://localhost:3000`, `https://x.com`) is used as-is; a
    bare host (`stripchat.com`) becomes the internet default `https://<host>`. This
    is what makes the miner work for HTTP / loopback / nonstandard-port targets
    while leaving every existing internet target unchanged."""
    b = base_or_host or ""
    return b if "://" in b else "https://" + b


def _proxy_get(url: str, timeout: int = 30) -> str:  # pragma: no cover - network seam
    import urllib.request
    op = urllib.request.build_opener(urllib.request.ProxyHandler({"http": _PROXY, "https": _PROXY}))
    req = urllib.request.Request(url, headers=_UA)
    return op.open(req, timeout=timeout).read().decode("utf-8", "replace")  # noqa: S310


def _direct_get(url: str, timeout: int = 30) -> str:  # pragma: no cover - network seam
    """Fetch WITHOUT the egress proxy — for a loopback target (localhost:PORT) the
    proxy/container can't see the host's service, and loopback never leaves the box
    so there is no IP to leak. Mirrors the arsenal runner's HOST_EXEC switch."""
    import urllib.request
    req = urllib.request.Request(url, headers=_UA)
    return urllib.request.urlopen(req, timeout=timeout).read().decode("utf-8", "replace")  # noqa: S310


def _resolve(src: str, base: str) -> str:
    """Resolve a `<script src>` against `base` (full base URL or bare host). Absolute
    srcs pass through; protocol-relative + relative srcs inherit the base scheme."""
    if src.startswith("http"):
        return src
    return urljoin(_as_base(base) + "/", src.lstrip("/") if not src.startswith("//") else src)


def main(argv: list[str] | None = None) -> int:  # pragma: no cover - CLI glue
    import argparse
    import json
    from pathlib import Path

    from amaterasu.agent.config import TARGETS_DIR

    ap = argparse.ArgumentParser(prog="python3 -m amaterasu.agent.js_api_miner",
                                 description="Mine the API catalog from a site's JS bundles (over egress).")
    ap.add_argument("apex")
    ap.add_argument("--html-file", help="read page HTML from a file instead of fetching the apex")
    ap.add_argument("--json", action="store_true", help="print the full catalog as JSON")
    args = ap.parse_args(argv)

    html = Path(args.html_file).read_text(encoding="utf-8") if args.html_file \
        else _proxy_get(f"https://{args.apex}/")
    res = mine_site(html, args.apex, body_fn=_proxy_get)

    apex_dir = Path(TARGETS_DIR) / args.apex
    (apex_dir / "recon").mkdir(parents=True, exist_ok=True)
    out_path = apex_dir / "recon" / "api_catalog.json"
    out_path.write_text(json.dumps(res, indent=1), encoding="utf-8")

    cat, hosts = res["catalog"], res["hosts"]
    sens = [e for e in cat if e["sensitive"]]
    print(f"scanned {res['scanned']} bundles ({res['failed']} failed) -> "
          f"{len(cat)} endpoints, {len(sens)} sensitive, {len(hosts)} api hosts")
    print(f"api hosts: {', '.join(hosts) or '(none)'}")
    if args.json:
        print(json.dumps(cat, indent=1))
    else:
        for e in sens:
            print(f"  {e['method']:6} {e['path']}")
    print(f"saved: {out_path}")
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
