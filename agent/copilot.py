"""SP4 co-pilot spine (Slice 1): attach to the operator's live Chrome (via a
BrowserBackend), observe the authenticated surface READ-ONLY, harvest the
AuthContext, and produce advisory suggestions. The agent NEVER drives the session
this slice. Live paths (Chrome spawn, MCP attach, the observe loop) are seams;
observe/suggest/leak-gate logic is pure + offline-tested."""
from __future__ import annotations

from amaterasu.agent import browser as B
from amaterasu.agent import crawl as crawl_mod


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
