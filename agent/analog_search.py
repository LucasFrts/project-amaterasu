"""Phase 3 — GitHub niche-analog search (UNAUTHENTICATED, egress-routed).

For a bespoke target with no precise analog, find same-niche open-source repos,
clone + mine the top few, and return a compact source digest that GROUNDS the
strategist's brief. UNAUTH only (user decision): no PAT, no Authorization header —
so there is no credential to leak through the rotating egress exit. The anonymous
repo-search + shallow clones all route through the egress proxy (IP cover); under
`--egress off` on a non-loopback run everything is skipped. Fail-open everywhere.

The niche-mined routes NEVER become target surface leads — this module only ever
returns a STRING digest (for the brief). That is the deliberate guard against the
phantom-route flood a different project's routes would cause in the worklist.
"""
from __future__ import annotations

import json
import os
import urllib.parse
import urllib.request


# fp tech tokens worth turning into a niche query (skip generic infra nouns).
_SKIP_TECH = {"ruby", "python", "php", "java", "node", "nodejs", "go", "nginx",
              "apache", "postgres", "postgresql", "mysql", "redis", "linux"}


def _build_query(fp: dict, sector) -> str:
    """Deterministic niche query from fp tech + the top sector keyword. No
    credential material ever goes in the query."""
    tech = [str(t).strip() for t in
            ((fp or {}).get("server", {}) or {}).get("tech", []) if str(t).strip()]
    specific = [t for t in tech if t.lower() not in _SKIP_TECH]
    slug = (sector or [{}])[0].get("sector", "") if sector else ""
    # GitHub ANDs query terms, so 3+ terms (and a hyphenated sector slug like
    # "community-forum") match almost nothing — confirmed live: "discourse rails
    # community-forum" -> 0, while "discourse forum" -> 594. Cap at 2 terms:
    # the single most-specific tech token + ONE sector keyword (the slug's last
    # word), or the sector words alone when no specific tech was fingerprinted.
    if specific:
        sector_kw = slug.split("-")[-1] if slug else ""
        terms = [specific[0]] + ([sector_kw] if sector_kw else [])
    elif slug:
        terms = slug.split("-")
    else:
        terms = tech[:1]
    return " ".join(dict.fromkeys(t for t in terms if t))   # dedup, preserve order


def _search_request(query: str, k: int = 3) -> urllib.request.Request:
    """Build the UNAUTH search Request. Separated so a test can assert it carries
    NO Authorization header (the credential-safety invariant)."""
    url = ("https://api.github.com/search/repositories?"
           + urllib.parse.urlencode({"q": query, "sort": "stars",
                                     "order": "desc", "per_page": max(1, k)}))
    return urllib.request.Request(url, headers={"Accept": "application/vnd.github+json",
                                                "User-Agent": "amaterasu"})


def _gh_repo_search(query: str, *, k: int = 3, egress: str = "proxy",
                    timeout: int = 20) -> list[dict]:  # pragma: no cover - network seam
    """UNAUTH GitHub repo search over the egress proxy. NO Authorization header.
    Returns [{full_name, default_branch, stars}]. Any failure -> []."""
    proxy = os.environ.get("AMATERASU_BROWSER_PROXY", "http://127.0.0.1:8888")  # call-time, parity w/ clone_analog
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    req = _search_request(query, k)
    try:
        with opener.open(req, timeout=timeout) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return []
    out = []
    for it in (data.get("items") or []):
        out.append({"full_name": it.get("full_name"),
                    "default_branch": it.get("default_branch") or "main",
                    "stars": int(it.get("stargazers_count") or 0)})
    return out


def search_niche(fp, sector, *, k: int = 3, api_fn=_gh_repo_search, egress: str = "proxy",
                 loopback_fn=None, exclude: set[str] | None = None,
                 sandbox: bool = False) -> list[dict]:
    # NB: loopback_fn is accepted for caller symmetry but intentionally NOT consulted
    # for the skip decision — egress=="off" hard-skips regardless of loopback (a
    # github fetch is third-party, never bare-IP). It is threaded to clone_analog.
    """fingerprint + sector -> top-K same-niche repos as [{org_repo, ref}] ranked
    by stars. UNAUTH, egress-routed; skipped under --egress off (non-loopback);
    fail-open -> []."""
    if sandbox:
        return []                         # --sandbox: never read code (belt-and-suspenders)
    # Hard-skip on egress off: a github clone/search is to a THIRD PARTY, so even a
    # loopback target run must not bare-IP github (the clone would have no proxy).
    # "nothing leaks" is stricter than Phase 2's loopback carve-out — github != target.
    if egress == "off":
        return []
    query = _build_query(fp, sector)
    if not query:
        return []
    try:
        items = api_fn(query, k=k, egress=egress)
    except Exception:
        return []
    excl = {e.lower() for e in (exclude or set())}
    ranked = sorted((i for i in (items or []) if i.get("full_name")),
                    key=lambda i: int(i.get("stars") or 0), reverse=True)
    out = []
    for i in ranked:
        fn = i["full_name"]
        if fn.lower() in excl:
            continue
        out.append({"org_repo": fn, "ref": i.get("default_branch") or "main"})
        if len(out) >= k:
            break
    return out


def niche_source_summary(fp, sector, host, *, cache_dir, egress, k=3,
                         search_fn=search_niche, clone_fn=None, mine_fn=None,
                         loopback_fn=None, sandbox: bool = False, elog=None) -> str:
    """Clone + mine the top-K niche repos -> a compact source digest string for the
    strategist. Returns "" on nothing/failure. NEVER adds surface (returns a str)."""
    from amaterasu.agent.analog_clone import clone_analog as _clone
    from amaterasu.agent.source_miner import mine_source as _mine
    clone = clone_fn or _clone
    mine = mine_fn or _mine
    if sandbox:
        return ""                          # --sandbox: never search/read code
    try:
        refs = search_fn(fp, sector, k=k, egress=egress, loopback_fn=loopback_fn)
    except Exception:
        refs = []
    parts: list[str] = []
    repos = 0
    for ref in refs or []:
        try:
            path = clone(ref, cache_dir=cache_dir, egress=egress, loopback_fn=loopback_fn)
            if not path:
                continue
            cat = mine(path)
        except Exception:
            continue
        repos += 1
        bits = []
        for r in (cat.get("routes") or [])[:5]:
            bits.append(f"{r.get('path')} [route] {r.get('file')}:{r.get('line')}")
        for s in (cat.get("sinks") or [])[:5]:
            bits.append(f"{s.get('nearest_route') or '?'} [{s.get('vuln_class')}] "
                        f"{s.get('file')}:{s.get('line')}")
        if bits:
            parts.append(f"{ref['org_repo']}: " + "; ".join(bits))
    if elog is not None:
        try:
            elog.subsystem("niche_search", host=host, repos=repos,
                           refs_found=len(refs or []))
        except Exception:
            pass
    return " || ".join(parts)
