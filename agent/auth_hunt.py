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


# ── items 5 + 7: authz-focused worklist selection ─────────────────────────────
# auth_hunt's budget is for AUTHENTICATED, object-scoped testing (IDOR/BOLA/privesc,
# tested cross-account). A measured run spent 68% of its replay traffic re-fuzzing ONE
# already-confirmed non-authz sqli endpoint (/rest/products/search) under the authed
# persona — payload fuzzing that is the HUNT phase's job, 0 conversion. These pure
# filters keep only authz-eligible leads out of the sweep and skip the non-authz
# re-fuzz of an already-confirmed endpoint, while still allowing an authz-class
# re-test of that same endpoint FROM A DIFFERENT IDENTITY (that IS the authz test).


def is_authz_class(item: dict) -> bool:
    """True when the lead's vuln_class is an authorization claim (IDOR/BAC/privesc/
    auth-bypass/ATO) — the only classes the cross-account authz replay can prove."""
    from amaterasu.agent import impact_validation as iv
    return iv._is_authz(item.get("vuln_class"))


def is_object_scoped_item(item: dict) -> bool:
    """True when the lead's URL carries an object reference — a numeric/uuid id path
    segment, or a ref-looking query param. Generic (reuses crawl.is_object_scoped /
    config.OBJECT_REF_KEYS), never a target-specific endpoint list."""
    from amaterasu.agent import crawl as _crawl
    from amaterasu.agent.endpoint_matrix import url_to_endpoint
    try:
        ep = url_to_endpoint(str(item.get("url", "") or ""))
    except Exception:
        return False
    params = list(ep.get("params") or [])
    p = str(item.get("param", "") or "").strip()
    # the item's own param may be a query KEY not already in the URL — include it so a
    # `?id=` style ref carried only on the surface item still counts as object-scoped.
    if p and not p.isdigit():
        params = params + [p]
    ep["params"] = params
    return _crawl.is_object_scoped(ep)


def _is_payload_fuzz_lead(item: dict) -> bool:
    """True when the lead's class is a payload-fuzz INJECTION class (sqli/xss/
    nosqli/ssti/xxe/rce/…) — its proof is a crafted, often encoded payload the HUNT
    phase sends, not a per-identity authorization diff. Keeping these out of the
    authed sweep is the whole point of the filter: a measured run spent 68% of its
    replay traffic re-fuzzing ONE confirmed sqli endpoint under the authed persona.
    Canonicalizes the (often editorialized) class string via coerce_vuln_class so
    "sqli (union-based, read impact)" resolves to 'sqli'. Mirrors config.PAYLOAD_CLASSES."""
    from amaterasu.agent.config import PAYLOAD_CLASSES
    from amaterasu.agent.vuln_catalog import coerce_vuln_class
    return coerce_vuln_class(item.get("vuln_class")) in PAYLOAD_CLASSES


def _is_static_asset_lead(item: dict) -> bool:
    """True when the lead's URL is a static asset (.js/.css/.png/.woff/.map/…) —
    bytes with no per-user authorization, so a cross-account replay proves nothing.
    Reuses endpoint_matrix's static-extension list (generic, never target-specific)."""
    from amaterasu.agent.endpoint_matrix import _STATIC_EXT
    from urllib.parse import urlsplit
    path = (urlsplit(str(item.get("url", "") or "")).path or "").lower()
    return path.endswith(_STATIC_EXT)


def authz_eligible(item: dict) -> bool:
    """Should this lead be worked by auth_hunt at all? Eligible when it is an
    authz-class lead, OR object-scoped (an id/ref to test cross-account), OR a
    replay-sweep case (source='replay' — cross-account surface by construction), OR
    a NON-STATIC server-data endpoint on a coarse class (regression fix below).

    NOT eligible: a payload-fuzz injection lead (sqli/xss on a search box) — that is
    the hunt phase's work — and static assets."""
    # 'replay' = cross-account replay surface; 'revocation' = a deterministically
    # confirmed broken-session-revocation case; 'session-fixation' = a deterministically
    # confirmed session-fixation case — all are session/authz surface by construction,
    # so keep them even though their vuln_class/url isn't object-scoped.
    if str(item.get("source", "")) in ("replay", "revocation", "session-fixation"):
        return True
    if is_authz_class(item) or is_object_scoped_item(item):
        return True
    # Regression fix (19% eval, 64f95da): the original filter dropped 163 leads, ALL
    # not_authz_surface — and among them were genuine BAC/IDOR surface hard-dropped
    # only because the LEAD'S coarse class (generic/business-logic/csrf/
    # info-disclosure) isn't in the strict authz token set and the URL carries no
    # numeric object id: REST collections (/api/Users), admin/internal endpoints
    # (/rest/admin/..., /internal), account/data actions (/data-export,
    # /rest/wallet/balance). A cross-account/unauth authz replay IS the right test for
    # those. So keep any NON-STATIC endpoint whose class is not payload-fuzz. The
    # original 68%-on-one-sqli-endpoint drain stays filtered (payload-fuzz below), and
    # the authed budget still caps how many are worked — this only changes WHICH leads
    # compete for the slots, steering them to real authz surface instead of fuzz.
    if _is_payload_fuzz_lead(item) or _is_static_asset_lead(item):
        return False
    return bool(str(item.get("url", "") or "").strip())


def select_authz_worklist(items: list[dict], confirmed: list[dict]):
    """Partition an authed worklist into (kept, skipped). `skipped` carries a reason
    per dropped lead for telemetry:
      - 'not_authz_surface' (item 7): not authz-eligible — payload fuzz, not auth_hunt's job.
      - 'confirmed_nonauthz' (item 5): endpoint already a confirmed finding AND the lead
        is non-authz — re-fuzzing confirmed surface. An AUTHZ lead on the same confirmed
        endpoint is a valid cross-account test and is KEPT."""
    from amaterasu.agent.finding_gate import is_duplicate_finding
    kept: list[dict] = []
    skipped: list[dict] = []
    conf = confirmed or []
    for it in items or []:
        if not authz_eligible(it):
            skipped.append({"item": it, "reason": "not_authz_surface"})
            continue
        if not is_authz_class(it) and is_duplicate_finding(
                {"vuln_class": it.get("vuln_class", ""), "url": it.get("url", "")}, conf):
            skipped.append({"item": it, "reason": "confirmed_nonauthz"})
            continue
        kept.append(it)
    return kept, skipped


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
