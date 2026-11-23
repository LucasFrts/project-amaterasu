"""XSS surface lane — deterministic producers that feed XSS confirmers.

`scan_dom_sinks` mines JS bundle text for a generic DOM-source-to-sink
co-occurrence (e.g. `location.hash` flowing into `innerHTML`) and emits
`dom-xss` candidate dicts. This is a GENERIC heuristic (token presence, not
an AST parse) — no app/framework-specific selectors or route names anywhere.

Pure + fail-open, mirroring `agent/js_api_miner.py`'s resilience: a bundle
body that is non-str/None/won't-parse is skipped, never raised. This module
only PRODUCES candidate dicts — it never confirms or promotes, and it makes
no network/oracle calls.
"""
from __future__ import annotations

import re

# generic DOM sink tokens (assignment/call targets that execute injected markup)
_DOM_SINKS = ("innerHTML", "outerHTML", "document.write", "insertAdjacentHTML", ".html(")

# generic DOM source tokens (attacker-influenced, client-only data)
_DOM_SOURCES = ("location.hash", "location.search", "document.URL", "location.href", "document.location")

# a `get('<key>')` / `['<key>']` lookup near a source — generic param-key extraction
_KEY_LOOKUP = re.compile(r"""(?:get|\[)\(?['"]([A-Za-z_][A-Za-z0-9_\-]*)['"]\)?""")

# a generic SPA route-table token: path:"..."/route:'...'
_ROUTE_TOKEN = re.compile(r"""(?:path|route)\s*:\s*['"`]([^'"`]+)['"`]""")


def _source_key(source: str, bundle_text: str) -> str | None:
    """Map a source token to its param key via a nearby `get('key')`/`['key']` lookup.

    Generic: only `location.hash` / `location.search` carry a key-value query/fragment
    shape worth extracting. Other sources (document.URL, location.href,
    document.location) have no generic key-lookup shape, so they fall back to the
    empty-key case and are dropped (per spec: no key -> drop, kept generic).
    """
    if source not in ("location.hash", "location.search"):
        return None
    idx = bundle_text.find(source)
    if idx == -1:
        return None
    window = bundle_text[idx:idx + 120]
    m = _KEY_LOOKUP.search(window)
    if m:
        return m.group(1)
    return None


def _has_key(text: str, key: str) -> bool:
    """True when `key` appears as a DELIMITED token in `text`, not a mid-word substring.

    Accepts `key=`, `?key=`, `&key=`, `:key`, `{key}`, `/key` and similar: the key
    must not be flanked by identifier characters (so `q` does not match `queue`).
    """
    if not key:
        return False
    return re.search(r"(?<![A-Za-z0-9_\-])" + re.escape(key) + r"(?![A-Za-z0-9_\-])", text) is not None


def _derive_route(bundle_text: str, source_key: str, routes: list[str]) -> str | None:
    """Derive a route for a candidate, or None when no route is derivable.

    Order: (1) a generic SPA route-table token (`path:`/`route:` literal) carrying
    the key as a delimited token; (2) a `routes` entry whose query/fragment carries
    the key as a delimited token; (3) the first `routes` entry with any query/fragment.
    Step (3) is a deliberately weaker fallback: dom-xss precision is bounded by route
    discovery and the DOM oracle gates false positives downstream. `None` drops the
    lead (honest route-discovery bound, not a bug).
    """
    for m in _ROUTE_TOKEN.finditer(bundle_text):
        token = m.group(1)
        if _has_key(token, source_key):
            return token
    qf_routes = [r for r in routes if "?" in r or "#" in r]
    for route in qf_routes:
        qf = route.split("?", 1)[1] if "?" in route else route.split("#", 1)[1]
        if _has_key(qf, source_key):
            return route
    return qf_routes[0] if qf_routes else None


def scan_dom_sinks(bundles: dict[str, str], routes: list[str]) -> list[dict]:
    """Scan JS bundle bodies for a DOM-source-to-sink pair and emit dom-xss candidates.

    `bundles` maps a bundle URL (unused beyond being a dict key — the route comes
    from `_derive_route`, not the bundle URL) to its text body. Non-str/empty bodies
    are skipped. Each candidate is deduped by `(url, param)`.
    """
    candidates: list[dict] = []
    seen: set[tuple[str, str]] = set()

    for _bundle_url, body in bundles.items():
        try:
            if not isinstance(body, str) or not body:
                continue

            sinks_present = [s for s in _DOM_SINKS if s in body]
            if not sinks_present:
                continue

            sources_present = [s for s in _DOM_SOURCES if s in body]
            if not sources_present:
                continue

            for source in sources_present:
                key = _source_key(source, body)
                if not key:
                    continue

                route = _derive_route(body, key, routes)
                if not route:
                    continue

                dedup_key = (route, key)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)

                candidates.append({
                    "vuln_class": "dom-xss",
                    "url": route,
                    "param": key,
                    "source": "dom-sink",
                })
        except Exception:
            continue

    return candidates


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

    dom_cands: list[dict] = []
    try:
        for c in scan_dom_sinks(fetched, routes or []):
            try:
                if scope_gate.allows(c["url"]):
                    dom_cands.append(c)
            except Exception:
                continue  # fail-closed
    except Exception:
        dom_cands = []

    adds: list[dict] = []
    try:
        adds = enumerate_injection_points(sd.state.get("surface", []), host_tech)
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
