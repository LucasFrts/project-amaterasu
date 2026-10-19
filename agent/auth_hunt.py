"""SP3 §4.8 authenticated-hunt assembly: the pure, offline-testable glue between
SP1 AuthContexts, SP2 crawl, and the SP3 replay sweep. All live I/O (browser crawl,
network replay, session probe) is passed in as injected seams so the orchestrator
phase stays thin and this logic is unit-testable without a browser or a network."""
from __future__ import annotations

from amaterasu.agent import crawl as crawl_mod
from amaterasu.agent import replay as replay_mod
from amaterasu.agent import rank as rank_mod
from amaterasu.agent import session as session_mod

# Login-wall markers reused for the feedback edge (kept local + small; session.py
# owns the authoritative probe markers, this is the coarse "hunt hit a login wall").
_LOGIN_WALL = ("log in", "login", "sign in", "signin", "unauthorized",
               "authentication required", "please authenticate", "401")


def live_auth_contexts(apex_dir, ctx_names, *, probe_fn) -> list[str]:
    """The subset of ctx_names whose AuthContext still loads AND reads logged-in
    (SP1 session doctor). probe_fn(ctx_dict)->bool is injected (bind session.session_probe
    to a runner in the orchestrator). Dead/missing contexts are dropped."""
    live: list[str] = []
    for name in ctx_names or []:
        ctx = session_mod.load(apex_dir, name)
        if ctx and probe_fn(ctx):
            live.append(name)
    return live


def sweep_pairs(live: list[str]) -> list[tuple]:
    """Ordered replay directions. One live context -> self-pair (the sweep's unauth
    replay leg still yields the unauth-diff BAC case; the cross leg self-compares and
    can never score a false strong IDOR by the own-object control). >=2 -> every
    ordered distinct pair (owner -> other, both directions)."""
    if not live:
        return []
    if len(live) == 1:
        return [(live[0], live[0])]
    return [(a, b) for a in live for b in live if a != b]


def _dedup(items: list[dict]) -> list[dict]:
    seen = set()
    out = []
    for it in items:
        key = (it.get("url", ""), it.get("param", ""), it.get("vuln_class", ""))
        if key not in seen:
            seen.add(key)
            out.append(it)
    return out


def authed_fallback_items(surface, probe_memory) -> list[dict]:
    """The authed-hunt fallback worklist for a target that never populated
    `surface` (a no-crawl / bare host:port run). Sources BOTH the discovered
    surface AND the endpoints the unauth hunt actually touched (probe_memory),
    so a surfaceless host still gets a non-empty authed worklist to re-probe under
    each live context. Deduped on (url, param, vuln_class); rows without a url, or
    probe_memory's empty mirror rows, are dropped."""
    out: list[dict] = []
    seen = set()

    def _add(url, param, vcls):
        if not url:
            return
        key = (url, param or "", vcls or "")
        if key in seen:
            return
        seen.add(key)
        out.append({"url": url, "param": param or "", "vuln_class": vcls or ""})

    for it in surface or []:
        _add(it.get("url"), it.get("param"), it.get("vuln_class"))
    for m in probe_memory or []:
        # probe_memory carries a populated row plus an empty mirror row per probe;
        # keep only rows that name a real class (the signal-bearing one).
        if m.get("vuln_class"):
            _add(m.get("url"), m.get("param"), m.get("vuln_class"))
    return out


def build_authed_surface(host, *, apex_dir, scope_gate, send_fn, live_ctxs,
                         capture_fn, sweep_fn, fallback_surface=None,
                         elog=None) -> list[dict]:
    """Assemble the authenticated worklist (§4.8 steps 2-4), deduped + impact-ranked.
    (2/3) dual-context crawl -> each context's endpoints as authed surface;
    (4) replay sweep across each sweep_pair -> replay_case authed surface.
    capture_fn(host,*,contexts)->{ctx:{"endpoints":[...]}} and
    sweep_fn(apex_dir,*,owner_ctx,other_ctx,scope_gate,send_fn)->[case,...] are the
    injected live seams (real = crawl.capture_contexts result + replay.sweep)."""
    items: list[dict] = []
    cap = capture_fn(host, contexts=live_ctxs) or {}
    captured = 0
    for ctx, res in cap.items():
        for it in crawl_mod.endpoints_to_surface((res or {}).get("endpoints", []), host):
            it["auth_level"] = "authed"
            it["captured_as"] = ctx
            items.append(it)
            captured += 1
    # Fallback: live contexts exist but capture yielded NO endpoints (a raw /
    # no-browser / no --crawl run). Without this the authed hunt silently no-ops
    # (hunts:0) despite live sessions + budget, because browser-capture was the only
    # authed-surface source. Re-seed the authed surface from the already-discovered
    # UNAUTH surface so those endpoints get re-probed under each live context (raw
    # HTTP, no browser). merge_authed_surface then promotes the matching unauth items
    # to authed in place. The replay sweep below still adds the cross-account cases.
    if not captured and fallback_surface:
        for it in fallback_surface:
            clone = dict(it)
            clone["auth_level"] = "authed"
            clone["source"] = "authed-fallback"
            items.append(clone)
        if elog is not None:
            elog.emit("subsystem", phase="auth_hunt",
                      detail={"name": "authed_surface_fallback", "reason": "no_capture",
                              "seeded": len(fallback_surface), "contexts": len(live_ctxs)})
    elif not captured and live_ctxs and elog is not None:
        # Live contexts + budget but capture AND fallback both empty => zero authed
        # hunts will run. Emit so this can't masquerade as a clean authed pass (the
        # Elastic hunts:0-with-live-contexts false-clean). Pairs with the
        # auth_untested end-of-run warning.
        elog.emit("subsystem", phase="auth_hunt",
                  detail={"name": "authed_surface_fallback", "reason": "empty_surface",
                          "seeded": 0, "contexts": len(live_ctxs)})
    for owner, other in sweep_pairs(live_ctxs):
        cases = sweep_fn(apex_dir, owner_ctx=owner, other_ctx=other,
                         scope_gate=scope_gate, send_fn=send_fn) or []
        items.extend(replay_mod.cases_to_surface(cases, host))
    return rank_mod.rank_surface(_dedup(items))


_PROMOTE_FIELDS = ("source", "impact_tier", "rank_boost", "confidence",
                    "captured_as", "why", "method")


def merge_authed_surface(sd, authed_items: list[dict]) -> int:
    """Merge authed surface items into sd, PROMOTING an existing (url,param,
    vuln_class) match in place rather than dropping it. Apex.add_surface dedups
    on that same key WITHOUT considering auth_level, so a same-endpoint authed
    item would otherwise be silently discarded whenever an unauth item for that
    endpoint already exists (e.g. from unauth hunt/crawl that never hit a login
    wall) — defeating the whole point of the authed sweep (cross-account IDOR/BAC
    on endpoints reachable both unauth and authed). Returns the count of items
    added-or-promoted; saves only if something changed."""
    surface = sd.state.setdefault("surface", [])
    index = {(it.get("url", ""), it.get("param", ""), it.get("vuln_class", "")): it
             for it in surface}
    n = 0
    for it in authed_items or []:
        key = (it.get("url", ""), it.get("param", ""), it.get("vuln_class", ""))
        existing = index.get(key)
        if existing is None:
            surface.append(it)
            index[key] = it
            n += 1
            continue
        existing["auth_level"] = "authed"
        for f in _PROMOTE_FIELDS:
            if f in it:
                existing[f] = it[f]
        n += 1
    if n:
        sd.save()
    return n


def retag_needs_session(sd) -> int:
    """Feedback edge (§4.8): an unauth surface item whose probe_memory shows a
    login wall / 401 is re-tagged authed so auth_hunt picks it up. Returns the count
    retagged. Deterministic; keyed on (url, param)."""
    mem = sd.state.get("probe_memory", [])
    walled = {(m.get("url", ""), m.get("param", ""))
              for m in mem
              if any(w in str(m.get("observed", "")).lower() for w in _LOGIN_WALL)}
    n = 0
    for it in sd.state.get("surface", []):
        if it.get("auth_level", "unauth") != "authed" and \
                (it.get("url", ""), it.get("param", "")) in walled:
            it["auth_level"] = "authed"
            it["source"] = "feedback"
            n += 1
    if n:
        sd.save()
    return n
