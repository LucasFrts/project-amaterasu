"""XSS surface lane — deterministic producers that feed XSS confirmers.

`enumerate_dom_route_candidates` triggers on SINK PRESENCE, not a static
source->sink data-flow pair. Diagnosis (real juice-shop main.js, minified
Angular): `bypassSecurityTrustHtml` x9 (Angular's DomSanitizer HTML-trust
bypass — the actual DOM-XSS sink) + `innerHTML` x23, but the SOURCE is the
Angular router (`ActivatedRoute`), never `location.hash` — so the old
source->sink pairing heuristic (`scan_dom_sinks`, removed) matched nothing on
a real framework SPA: it needed a source token physically near a sink token
in the minified text, and framework-mediated flow never looks like that.
Static data-flow can't model framework-mediated flow in minified code.

The fix: a dangerous sink ANYWHERE in a bundle is enough to justify probing —
precision is recovered downstream by the live DOM-execution oracle
(`xss_dom_oracle.xss_dom_check`), which only confirms on an OBSERVED execution
side-effect, never on reflected text. This keeps FP at 0 while closing the
false-negative gap: this module only PRODUCES candidate dicts for the oracle
to try, it never confirms, promotes, or makes a network/oracle call itself.

Pure + fail-open, mirroring `agent/js_api_miner.py`'s resilience: a bundle
body that is non-str/None/won't-parse is skipped, never raised. All markers
and the common-param wordlist are GENERIC — no app/framework-specific
selectors or route names anywhere.
"""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlsplit, urlunsplit

# generic DOM sink tokens: raw-markup-write / HTML-trust-bypass targets across
# vanilla JS, jQuery, Angular, React and Vue — any one of these, present
# ANYWHERE in a bundle, is enough to justify a live DOM-XSS probe.
_DOM_SINKS = (
    "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", ".html(",
    "bypassSecurityTrustHtml", "bypassSecurityTrust", "dangerouslySetInnerHTML",
    "v-html",
)

# a generic SPA route-table token: path:"..."/route:'...' — used only to
# derive EXTRA candidate routes from bundle text (never app-specific).
_ROUTE_TOKEN = re.compile(r"""(?:path|route)\s*:\s*['"`]([^'"`]+)['"`]""")

# generic common query-param wordlist probed when a route carries no param of
# its own — no app/framework-specific names.
_COMMON_QUERY_PARAMS = ("q", "query", "search", "s", "term", "keyword", "id",
                        "name", "page", "lang", "redirect", "returnUrl", "url")


def dom_sink_present(bundles: dict[str, str]) -> bool:
    """True iff ANY bundle body contains ANY `_DOM_SINKS` marker. Resilient:
    a non-dict/None `bundles`, or a non-str/None body, is skipped, never
    raised."""
    try:
        for body in (bundles or {}).values():
            try:
                if isinstance(body, str) and body and any(s in body for s in _DOM_SINKS):
                    return True
            except Exception:
                continue
    except Exception:
        return False
    return False


def _bundle_derived_routes(bundles: dict[str, str]) -> list[str]:
    """Derive EXTRA candidate routes from a bundle's own router-table path
    literals (generic `path:"..."`/`route:"..."` tokens) — a best-effort
    source for when the caller has no live-crawl routes to pass in. A bare
    token becomes `http://<bundle's own host>/#/<token>`; a token that is
    already a full URL is used as-is. Fail-open, deduped, order-preserving."""
    out: list[str] = []
    seen: set[str] = set()
    for bundle_url, body in (bundles or {}).items():
        try:
            if not isinstance(body, str) or not body:
                continue
            parts = urlsplit(str(bundle_url))
            base = f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else None
            for m in _ROUTE_TOKEN.finditer(body):
                token = (m.group(1) or "").strip()
                if not token:
                    continue
                if token.startswith("http://") or token.startswith("https://"):
                    route = token
                elif base:
                    route = f"{base}/#/{token.lstrip('/')}"
                else:
                    continue
                if route not in seen:
                    seen.add(route)
                    out.append(route)
        except Exception:
            continue
    return out


def _route_param_keys(route: str) -> list[str]:
    """Param keys the route already carries — its real query string, AND (the
    generic hash-routing convention) a `?key=value` segment embedded inside
    the fragment, e.g. `#/search?q=`. Fail-open: a bad route yields []."""
    try:
        parts = urlsplit(route)
        keys = [k for k, _ in parse_qsl(parts.query, keep_blank_values=True)]
        frag = parts.fragment or ""
        if "?" in frag:
            keys.extend(k for k, _ in parse_qsl(frag.split("?", 1)[1], keep_blank_values=True))
        return keys
    except Exception:
        return []


def _route_base_key(route: str) -> str:
    """Dedup identity for a route: strip real-query VALUES and any
    fragment-embedded query (both are probe-time constructs, not route
    identity), keep the fragment path."""
    try:
        parts = urlsplit(route)
        frag_path = parts.fragment.split("?", 1)[0] if parts.fragment else ""
        return urlunsplit((parts.scheme, parts.netloc, parts.path, "", frag_path))
    except Exception:
        return route


def _shape_probe_url(route: str, param: str) -> str:
    """Return `route` unchanged as the candidate's probe URL.

    `xss_probe._injection_point`/`_probe_url` are now fragment-aware (see
    their own docstrings): a param not already a REAL query key on a URL
    that carries a non-empty fragment is correctly treated as a
    `fragment_query` injection point and landed INSIDE the fragment
    (`http://h/#/search` + param `q` -> probe url
    `http://h/#/search?q=<marker>`), which is exactly where a hash-router SPA
    (the dominant SPA routing style — it reads ONLY `location.hash`, never
    `location.search`) actually looks. An earlier version of this function
    pre-stuffed `param` into the REAL query as a workaround for
    `_injection_point` not understanding fragments — that workaround is now
    counter-productive: pre-adding `param` to the real query makes
    `_injection_point` see it as an already-real-query key and pick
    `"query"` instead of `"fragment_query"`, which is exactly the false
    negative this function used to paper over with an "approximation". No
    shaping is needed anymore; kept as a named seam (not inlined) so a
    future caller-side normalization has one obvious place to add it."""
    return route


def enumerate_dom_route_candidates(routes: list[str], bundles: dict[str, str],
                                   *, cap: int = 24) -> list[dict]:
    """Emit `dom-xss` candidates for the live DOM-execution oracle to try.

    Triggers ONLY when `dom_sink_present(bundles)` is True (no dangerous sink
    anywhere -> nothing to probe, `[]`). For each route: if it already
    carries param keys (real query or fragment-embedded query), probe those;
    otherwise probe the generic `_COMMON_QUERY_PARAMS` wordlist. Each
    candidate is `{"vuln_class": "dom-xss", "url": <shaped probe url>,
    "param": <key>, "source": "dom-sink-probe"}`. Deduped by
    `(route-identity, param)`, capped at `cap`. Pure (no network/confirm) —
    the oracle owns execution + confirm; this only produces leads.

    ORDERING (2026-11-29, fixes DOM-XSS executed=0): emission is **breadth-first**,
    not depth-first per route. A naive `for route: for param in wordlist` let the
    first ~2 param-less routes (13 wordlist params each) eat the whole cap, so a
    real reflective sink on a LATER route (e.g. a hash-router `#/search?q=`) never
    entered the candidate set and the oracle never drove it. Instead:
      1. Routes that already CARRY a real param key are observed sinks (stronger
         than any wordlist guess) and lead, in route order.
      2. Remaining (param-less) routes are probed column-major over the wordlist:
         every route's TOP param (`q`) before any route's 2nd param, etc. Because
         `_COMMON_QUERY_PARAMS` is ordered search-first, this also means the
         reflective params outrank `id`/`page`/… across all routes.
    So every route's single most-reflective param gets a cap slot before one
    greedy route can starve the rest — generic, no per-target knowledge.
    """
    try:
        if not dom_sink_present(bundles):
            return []
    except Exception:
        return []

    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    cap = max(0, int(cap or 0))

    # Split routes into keyed (observed-param sinks) and wordlist (param-less),
    # preserving route order within each group.
    keyed: list[tuple[str, str, list[str]]] = []      # (route, base_key, real keys)
    wordlist: list[tuple[str, str]] = []              # (route, base_key)
    for route in routes or []:
        if not isinstance(route, str) or not route:
            continue
        try:
            base_key = _route_base_key(route)
            keys = _route_param_keys(route)
        except Exception:
            continue
        if keys:
            keyed.append((route, base_key, keys))
        else:
            wordlist.append((route, base_key))

    def _emit(route: str, base_key: str, param: str) -> bool:
        """Append one candidate; return True once the cap is hit."""
        if len(out) >= cap:
            return True
        dedup_key = (base_key, param)
        if dedup_key in seen:
            return False
        seen.add(dedup_key)
        out.append({
            "vuln_class": "dom-xss",
            "url": _shape_probe_url(route, param),
            "param": param,
            "source": "dom-sink-probe",
        })
        return len(out) >= cap

    # Pass 1 — keyed routes lead (concrete observed sinks).
    for route, base_key, keys in keyed:
        for param in keys:
            if _emit(route, base_key, param):
                return out

    # Pass 2 — param-less routes, column-major over the wordlist so every route's
    # top param is tried before any route's lower-priority params.
    for param in _COMMON_QUERY_PARAMS:
        for route, base_key in wordlist:
            if _emit(route, base_key, param):
                return out
    return out


def _base_url(url: str) -> str:
    return url.split("#", 1)[0].split("?", 1)[0]


def enumerate_injection_points(surface: list[dict], host_tech: dict | None = None) -> list[dict]:
    """Turn harvested surface endpoints into param-bearing `xss` leads.

    Uses `endpoint_matrix`'s own classifier (no app-specific rules). A
    `(url, param)` already carried in some surface item's explicit `params`
    is not re-emitted. Pure + fail-open: a bad item is skipped. Deduped by
    `(url, param)`.
    """
    from amaterasu.agent import endpoint_matrix

    represented: set[tuple[str, str]] = set()
    for it in surface or []:
        try:
            for p in it.get("params") or []:
                represented.add((_base_url(it["url"]), str(p)))
        except Exception:
            continue

    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for it in surface or []:
        try:
            url = it["url"]
            method = it.get("method") or "GET"
            ep = endpoint_matrix.url_to_endpoint(url, method)
            for cls, param, _tier, _rank in endpoint_matrix.endpoint_vuln_classes(ep, host_tech):
                if cls != "xss" or not param:
                    continue
                if (_base_url(url), param) in represented or (url, param) in seen:
                    continue
                seen.add((url, param))
                out.append({"url": url, "params": [param], "method": method,
                            "vuln_class": "xss", "source": "xss-surface"})
        except Exception:
            continue
    return out


# body-field types that can carry a reflected-XSS string. An int/number/bool
# field is IIV's domain (negative-zero etc.), never a markup sink, so XSS leads
# are emitted ONLY for string-ish fields — generic, no app-specific names.
_XSS_BODY_TYPES = ("str", "string", "text", "", None)
_BODY_METHODS = ("POST", "PUT", "PATCH")


def enumerate_body_injection_points(surface: list[dict],
                                    host_tech: dict | None = None) -> list[dict]:
    """Turn harvested surface endpoints' REQUEST-BODY field names into `xss`
    leads — the body-injection analog of `enumerate_injection_points` (which
    only ever emits URL-param leads, so a stored/reflected XSS that lands in a
    JSON/form body field — the whole api-only / stored-XSS class — was never
    surfaced at all: `not-seen`).

    A surface item already carries its mined `body_shape` ({field: type_name})
    + `method` + `content_type` (openapi / crawl / js-catalog items do). For a
    mutating method (POST/PUT/PATCH) and each STRING-ish field (int/number/bool
    fields are IIV's domain, never a markup sink), emit
    `{"url", "method", "vuln_class": "xss", "body_field", "content_type",
    "source": "xss-surface-body"}`. Pure + fail-open; a bad item is skipped.
    Deduped by `(url, method, field)`. Produces leads only — never confirms."""
    out: list[dict] = []
    seen: set[tuple[str, str, str]] = set()
    for it in surface or []:
        try:
            shape = it.get("body_shape")
            if not isinstance(shape, dict) or not shape:
                continue
            method = str(it.get("method") or "POST").upper()
            if method not in _BODY_METHODS:
                continue
            url = it["url"]
            ctype = str(it.get("content_type") or "application/json")
            for field, tname in shape.items():
                field = str(field or "").strip()
                if not field:
                    continue
                t = str(tname or "").strip().lower()
                if t not in _XSS_BODY_TYPES:
                    continue   # typed numeric/bool -> not a string XSS sink
                dk = (_base_url(url), method, field)
                if dk in seen:
                    continue
                seen.add(dk)
                out.append({"url": url, "method": method, "vuln_class": "xss",
                            "body_field": field, "content_type": ctype,
                            "source": "xss-surface-body"})
        except Exception:
            continue
    return out


def run(sd, *, bundle_urls: list[str], routes: list[str], fingerprint: dict, body_fn,
        scope_gate, budget: int, elog, host_tech: dict | None = None) -> dict:
    """Fetch in-scope bundles, scan DOM sinks, enumerate injection points, stash, emit.

    Appends enumerated `xss` items to `sd.state["surface"]` and stashes dom-xss
    candidates on `sd.state["xss_dom_sink_candidates"]`. Produces leads only —
    never confirms/promotes. Never raises. Emits exactly one `xss_surface`
    subsystem event.
    """
    fetched: dict[str, str] = {}
    errors = 0
    try:
        if body_fn is not None and bundle_urls:
            n = 0
            for url in bundle_urls:
                if n >= max(0, int(budget or 0)):
                    break
                try:
                    if not scope_gate.allows(url):
                        continue
                except Exception:
                    continue  # fail-closed
                n += 1
                try:
                    txt = body_fn(url)
                except Exception:
                    errors += 1
                    continue
                if isinstance(txt, str) and txt:
                    fetched[url] = txt
    except Exception:
        pass

    try:
        merged_routes = list(dict.fromkeys(list(routes or []) + _bundle_derived_routes(fetched)))
    except Exception:
        merged_routes = list(routes or [])

    dom_cands: list[dict] = []
    try:
        for c in enumerate_dom_route_candidates(merged_routes, fetched):
            try:
                if scope_gate.allows(c["url"]):
                    dom_cands.append(c)
            except Exception:
                continue  # fail-closed
    except Exception:
        dom_cands = []

    adds: list[dict] = []
    try:
        base_surface = sd.state.get("surface", [])
        adds = enumerate_injection_points(base_surface, host_tech)
        # body-field XSS leads (api-only / stored XSS in a JSON/form body) —
        # read from the SAME surface items' mined body_shape, so a body-injection
        # point is surfaced as a lead instead of staying `not-seen`.
        adds = adds + enumerate_body_injection_points(base_surface, host_tech)
        sd.state.setdefault("surface", []).extend(adds)
        sd.state["xss_dom_sink_candidates"] = dom_cands
        sd.save()
    except Exception:
        pass

    if errors and not (adds or dom_cands):
        outcome = "fetch_errors"
    elif adds or dom_cands:
        outcome = "leads_added"
    elif not fetched:
        outcome = "no_bundles"
    else:
        outcome = "no_leads"
    try:
        elog.subsystem("xss_surface", ran=True, fired=bool(adds or dom_cands),
                       endpoints_added=len(adds), bundles_fetched=len(fetched),
                       dom_candidates_added=len(dom_cands), outcome=outcome)
    except Exception:
        pass
    return {"endpoints_added": len(adds), "dom_candidates": dom_cands, "ran": True}
