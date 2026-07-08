"""SP4 co-pilot spine (Slice 1): attach to the operator's live Chrome (via a
BrowserBackend), observe the authenticated surface READ-ONLY, harvest the
AuthContext, and produce advisory suggestions. The agent NEVER drives the session
this slice. Live paths (Chrome spawn, MCP attach, the observe loop) are seams;
observe/suggest/leak-gate logic is pure + offline-tested."""
from __future__ import annotations

from amaterasu.agent import browser as B
from amaterasu.agent import crawl as crawl_mod
from amaterasu.agent import rank as rank_mod


def observe_once(backend, *, in_scope_fn, origin_apex, apex_dir,
                 session_name="copilot", save_fn=None) -> dict:
    """One read-only observation pass over the operator's live session. Returns the
    scope-tagged surface (dedup by endpoint_key, KEEPS out-of-scope tagged) and
    harvests the AuthContext from IN-SCOPE requests only (persisted iff non-empty).
    backend is a BrowserBackend; save_fn defaults to browser.save_capture."""
    rows = backend.observe_network() or []
    seen: set = set()
    surface: list[dict] = []
    detail_reqs: list[dict] = []
    for r in rows:
        ep = crawl_mod.to_endpoint(r)
        if ep is None:
            continue
        key = crawl_mod.endpoint_key(ep)
        if key in seen:
            continue
        seen.add(key)
        ep["in_scope"] = bool(in_scope_fn(ep["url"]))
        surface.append(ep)
        if ep["in_scope"]:
            try:
                detail_reqs.append(backend.get_request(r.get("reqid")))
            except Exception:
                pass          # one bad detail never sinks the observation
    ctx = B.capture_session(detail_reqs, name=session_name, origin_apex=origin_apex)
    saved = None
    if ctx.get("cookies") or ctx.get("headers"):
        (save_fn or B.save_capture)(apex_dir, ctx)
        saved = session_name
    return {"surface": surface, "authcontext_saved": saved}


def suggest(surface, *, provider=None, query_fn=None) -> list[dict]:
    """Advisory probe cards for the operator (SP4 §7.1). Deterministic base:
    classify_endpoint over each IN-SCOPE endpoint (generic dropped), impact-ranked.
    Optional ONE bounded LLM enrich annotates `why`; any error falls back to the
    deterministic cards (fail-open — a missing suggestion is never fatal)."""
    cards: list[dict] = []
    for ep in surface or []:
        if not ep.get("in_scope"):
            continue
        cls = crawl_mod.classify_endpoint(ep)
        if cls.get("vuln_class") == "generic":
            continue
        params = ep.get("params") or []
        cards.append({"vuln_class": cls["vuln_class"], "url": ep.get("url", ""),
                      "param": params[0] if params else "",
                      "impact_tier": cls["impact_tier"], "rank_boost": cls["rank_boost"],
                      "why": "", "confidence": "lead"})
    cards = rank_mod.rank_surface(cards)
    if provider is not None and cards:
        try:
            cards = _enrich(cards, provider=provider, query_fn=query_fn)
        except Exception:
            pass       # fail-open: keep the deterministic cards
    return cards


def _enrich(cards, *, provider, query_fn):
    """One bounded LLM pass that fills each card's `why` from RAG intel. Best-effort;
    the caller wraps this in try/except (fail-open). Kept small + injected for tests."""
    from amaterasu.agent import analyst as analyst_mod
    classes = sorted({c["vuln_class"] for c in cards})
    intel = analyst_mod.analyze(" ".join(classes), query_fn=query_fn) if query_fn else []
    hint = "; ".join(str(i.get("title", ""))[:80] for i in intel[:3])
    for c in cards:
        c["why"] = hint or c["vuln_class"]
    return cards
