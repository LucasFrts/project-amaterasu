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
from urllib.parse import urlparse

# service-definition forms the bundlers emit:
#   {path:`/x/${id}/y`,method:"GET"}   {path:"/x",method:"POST"}
_PATH_METHOD = re.compile(
    r"""path:\s*(?P<q>[`"'])(?P<path>/[^`"']+?)(?P=q)\s*,\s*method:\s*["'](?P<method>[A-Z]+)["']"""
)
#   e.get(`/x/${id}`)   client.post("/x", body)
_VERB_CALL = re.compile(
    r"""\.(?P<method>get|post|put|delete|patch)\(\s*(?P<q>[`"'])(?P<path>/[^`"']+?)(?P=q)"""
)

# a param placeholder in any of the forms a bundle/spec uses -> {id}
_PARAM = re.compile(r"\$\{[^}]+\}|\{[^}]+\}|:[A-Za-z_][A-Za-z0-9_]*")

_SENSITIVE = re.compile(
    r"age-verif|email|phone|kyc|document|payout|billing|card|balance|wallet|"
    r"payment|address|password|2fa|token|session|verif|private|messag|"
    r"conversation|transaction|order|withdraw|admin|role|permission|impersonat|"
    r"refund|invoice|ssn|tax|bank|payin|payout",
    re.I,
)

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


def is_sensitive(path: str) -> bool:
    """True if the path looks security-relevant (PII / money / auth / messaging) —
    used to rank the catalog so the hunter probes the juicy endpoints first."""
    return bool(_SENSITIVE.search(path or ""))


def build_catalog(js_texts: Iterable[str]) -> list[dict]:
    """Aggregate endpoint templates across bundles into a sorted, deduped catalog:
    `[{method, path, sensitive}]`, ordered by path then method."""
    eps: set[tuple[str, str]] = set()
    for txt in js_texts:
        eps |= mine_endpoints(txt)
    return [
        {"method": meth, "path": path, "sensitive": is_sensitive(path)}
        for path, meth in sorted((p, m) for (m, p) in eps)
    ]


def mine_bundles(bundle_urls: list[str], *, body_fn) -> dict:
    """Fetch each bundle (`body_fn(url)->js text`, over egress) and mine it.
    Fail-open per bundle. Returns `{catalog, hosts, scanned, failed}`."""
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
    return {
        "catalog": build_catalog(texts),
        "hosts": sorted(hosts),
        "scanned": scanned,
        "failed": failed,
    }


def mine_site(html: str, apex: str, *, body_fn) -> dict:
    """Page HTML -> API catalog. Extract every `<script src>`, resolve relative
    srcs against `apex`, fetch + mine each bundle over the injected `body_fn`
    (egress). Thin, testable orchestration over `extract_script_srcs`/`mine_bundles`."""
    srcs = [_resolve(s, apex) for s in extract_script_srcs(html)]
    return mine_bundles(srcs, body_fn=body_fn)


# ── catalog -> ranked hunt surface ────────────────────────────────────────────

_STATE = {"POST", "PUT", "PATCH", "DELETE"}


def classify_catalog_entry(entry: dict) -> dict:
    """Deterministic {method,path,sensitive} -> {vuln_class, impact_tier, rank_boost}.
    impact_tier 1 = hunted first. A state-changing call on a money/PII endpoint is
    the top surface (business-logic money mutation); a state-changing id endpoint is
    tier-1 IDOR; a read on an id endpoint is tier-2 IDOR; a sensitive read is tier-2
    business-logic; everything else floors. Rules only — never LLM."""
    path = entry.get("path") or ""
    method = (entry.get("method") or "GET").upper()
    has_id = "{id}" in path
    state = method in _STATE
    sensitive = bool(entry.get("sensitive"))
    if state and (has_id or sensitive):
        return {"vuln_class": "business-logic" if sensitive else "idor",
                "impact_tier": 1, "rank_boost": 3}
    if has_id:
        return {"vuln_class": "idor", "impact_tier": 2, "rank_boost": 2}
    if sensitive:
        return {"vuln_class": "business-logic", "impact_tier": 2, "rank_boost": 1}
    return {"vuln_class": "generic", "impact_tier": 3, "rank_boost": 0}


def catalog_to_surface(catalog: list[dict], host: str) -> list[dict]:
    """Convert a mined catalog into hunt surface items the blackboard understands.
    One item per endpoint template; carries the deterministic vuln_class + impact
    ranking so `rank_surface` probes the money/PII endpoints first. The `{id}`
    template stays in the url (the hunter resolves it)."""
    out: list[dict] = []
    for e in catalog or []:
        cls = classify_catalog_entry(e)
        path = e.get("path") or ""
        out.append({
            "url": f"https://{host}{path}", "host": host, "param": "",
            "vuln_class": cls["vuln_class"], "impact_tier": cls["impact_tier"],
            "rank_boost": cls["rank_boost"], "method": (e.get("method") or "GET").upper(),
            "resource": path, "case": "js-catalog", "source": "js_api_miner"})
    return out


# ── CLI (egress-proxied; host has NO VPN, so bundles MUST go through the proxy) ──

_PROXY = os.environ.get("AMATERASU_BROWSER_PROXY", "http://127.0.0.1:8888")


def _proxy_get(url: str, timeout: int = 30) -> str:  # pragma: no cover - network seam
    import urllib.request
    op = urllib.request.build_opener(urllib.request.ProxyHandler({"http": _PROXY, "https": _PROXY}))
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    })
    return op.open(req, timeout=timeout).read().decode("utf-8", "replace")  # noqa: S310


def _resolve(src: str, apex: str) -> str:
    if src.startswith("http"):
        return src
    if src.startswith("//"):
        return "https:" + src
    return f"https://{apex}" + (src if src.startswith("/") else "/" + src)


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
