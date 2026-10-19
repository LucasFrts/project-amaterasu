"""Per-host hunt budget: what a host is worth, what quota it gets, and what happens
to the quota it does not spend (S0 design, 2026-09-07).

Pure and deterministic — no LLM, no network, no clock. The orchestrator owns every
live seam; this module only does arithmetic over state dicts, so it is fully
offline-testable and `--mock` stays honest.

Motivation: on the 2026-09-02 privy.io run the hunt loop shared one global budget
across a sequential host loop, so the first-ordered host legally consumed 87% of it
while the two product hosts got 3 hunts and 0 hunts respectively.
"""
from __future__ import annotations

import math
from urllib.parse import urlparse

from amaterasu.agent.config import (HOST_BUDGET_MAX_SHARE, HOST_BUDGET_MIN_PER_HOST,
                                    HOST_VALUE_PRODUCT_WEIGHT,
                                    HOST_VALUE_SENSITIVE_WEIGHT,
                                    HOST_VALUE_SIGNAL_WEIGHT,
                                    HOST_VALUE_SURFACE_WEIGHT,
                                    LEAD_ABSENT_STATUSES,
                                    REACHABILITY_PROBE_RETRIES)
from amaterasu.agent.endpoint_matrix import is_sensitive

# Path fragments that mark a host as an application rather than a brochure site.
_PRODUCT_TOKENS = ("/login", "/signin", "/session", "/account", "/dashboard",
                   "/admin", "/api/", "/oauth", "/auth", "/graphql")


def _path_of(item: dict) -> str:
    """The path of a surface item: its recorded `resource` when present, else the
    path parsed out of its URL. Never raises on a malformed item."""
    try:
        res = str(item.get("resource") or "")
        if res:
            return res
        return urlparse(str(item.get("url") or "")).path or ""
    except Exception:
        return ""


def _is_product_item(item: dict, path: str) -> bool:
    if str(item.get("auth_level") or "") == "authed":
        return True
    lp = path.lower()
    return any(tok in lp for tok in _PRODUCT_TOKENS)


def host_value(state, *, signal_score: float = 0.0) -> float:
    """What this host is worth hunting. Deterministic, never raises.

    Volume is log-scaled because 311 surface items are not worth three times 104 —
    past a point more of the same surface stops buying coverage. Sensitivity and
    product-ness are weighted above raw volume, and the triage signal confidence
    (the orchestrator's former sole criterion) is now one term among several.
    """
    if not isinstance(state, dict):
        return 0.0
    surface = state.get("surface") or []
    if not isinstance(surface, list):
        surface = []
    sensitive = 0
    product = 0
    for item in surface:
        if not isinstance(item, dict):
            continue
        path = _path_of(item)
        if is_sensitive(path):
            sensitive += 1
        if _is_product_item(item, path):
            product += 1
    try:
        signal = float(signal_score or 0.0)
    except (TypeError, ValueError):
        signal = 0.0
    return (HOST_VALUE_SURFACE_WEIGHT * math.log1p(len(surface))
            + HOST_VALUE_SENSITIVE_WEIGHT * math.log1p(sensitive)
            + HOST_VALUE_PRODUCT_WEIGHT * math.log1p(product)
            + HOST_VALUE_SIGNAL_WEIGHT * signal)


def _ordered(hosts: list[str], vals: dict) -> list[str]:
    """Highest value first; ties broken by host name so allocation is deterministic
    regardless of the caller's input order."""
    return sorted(hosts, key=lambda h: (-vals.get(h, 0.0), h))


def allocate(hosts, total: int, *, value_fn, min_per_host: int | None = None,
             max_share: float | None = None) -> dict:
    """Split `total` hunts across `hosts`, proportional to value, with a floor and a
    ceiling. Returns {host: quota}; the sum never exceeds `total`.

    The ceiling is the fix for the shared-budget drain: no host may take more than
    `max_share` of the pool, so the product hosts stay funded even when the value
    heuristic ranks them wrong.
    """
    min_per_host = HOST_BUDGET_MIN_PER_HOST if min_per_host is None else min_per_host
    max_share = HOST_BUDGET_MAX_SHARE if max_share is None else max_share
    hosts = [h for h in (hosts or [])]
    if not hosts:
        return {}
    if total <= 0:
        return {h: 0 for h in hosts}
    if len(hosts) == 1:
        # The ceiling exists to stop one host starving the others. With a single
        # host there is nobody to starve, and applying it would silently shrink
        # every single-host run's budget to max_share of itself.
        return {hosts[0]: total}

    vals = {}
    for h in hosts:
        try:
            vals[h] = max(0.0, float(value_fn(h)))
        except Exception:
            vals[h] = 0.0
    order = _ordered(hosts, vals)

    # Too little budget to floor every host: fund the most valuable ones, one each.
    if total < len(hosts) * min_per_host:
        alloc = {h: 0 for h in hosts}
        for h in order[:total]:
            alloc[h] = 1
        return alloc

    alloc = {h: min_per_host for h in hosts}
    rest = total - min_per_host * len(hosts)
    ceiling = max(min_per_host, int(total * max_share))
    pool = sum(vals.values())
    if rest > 0:
        distributed = 0
        if pool > 0:
            for h in order:
                share = int(rest * vals[h] / pool)
                room = max(0, ceiling - alloc[h])
                give = min(share, room)
                alloc[h] += give
                distributed += give
        else:
            # even split when all hosts score 0
            share = rest // len(order)
            for h in order:
                room = max(0, ceiling - alloc[h])
                give = min(share, room)
                alloc[h] += give
                distributed += give
        # Second pass: a host's proportional share can exceed the ceiling's room
        # (a skewed value distribution strands most of `total` against it), so
        # anything not placed above is NOT dropped — it is offered to hosts still
        # under their own ceiling, in the same deterministic value order, until
        # either the leftover is exhausted or every host sits at its ceiling.
        leftover = rest - distributed
        if leftover > 0:
            for h in order:
                if leftover <= 0:
                    break
                room = max(0, ceiling - alloc[h])
                if room <= 0:
                    continue
                give = min(leftover, room)
                alloc[h] += give
                leftover -= give
    return alloc


def reclaim(alloc: dict, host: str, unused: int, *, remaining, value_fn) -> dict:
    """Return a NEW alloc where `host` gives back `unused` quota, redistributed
    across `remaining` by value. Total budget is conserved: a host that finished
    early or was abandoned never burns its share."""
    out = dict(alloc or {})
    held = max(0, int(out.get(host, 0)))
    try:
        give = max(0, int(unused))
    except (TypeError, ValueError):
        give = 0
    give = min(give, held)
    out[host] = held - give
    rest = [h for h in (remaining or []) if h != host]
    if give <= 0 or not rest:
        return out

    vals = {}
    for h in rest:
        try:
            vals[h] = max(0.0, float(value_fn(h)))
        except Exception:
            vals[h] = 0.0
    order = _ordered(rest, vals)
    pool = sum(vals.values())
    handed = 0
    for h in order:
        share = int(give * vals[h] / pool) if pool > 0 else give // len(order)
        out[h] = out.get(h, 0) + share
        handed += share
    if handed < give:   # integer remainder — the most valuable host takes it
        out[order[0]] = out.get(order[0], 0) + (give - handed)
    return out


def probe_reachable(url: str, *, send_fn, retries: int | None = None) -> dict:
    """Does this host answer at all? One GET of the host root through the caller's
    send_fn (the orchestrator passes replay.build_send_fn, so the fail-closed egress
    leak guard and the ROE header come along). Returns
    {"reachable": bool, "status": int | str, "refused": str | None}.

    ANY HTTP status counts as reachable, 401/403 included — a login wall proves the
    host answers. Only a transport failure (timeout, refused connection, egress
    refusal) is unreachable, and only after `retries` further attempts, so one
    network hiccup never abandons a host.

    An egress refusal (send_fn's fail-closed leak guard tripping) is evidence about
    OUR transport, not about the host — `refused` carries the refusal string so the
    caller can tell the two apart and NOT treat a broken egress mesh as proof every
    host in the run is down.

    This is the evidence the hunt loop lacked: `unreachable_streak` infers a dead
    host from absent telemetry, which also reads empty for a hunt that cleared an
    endpoint without recording a probe. A real probe can be acted on; an inference
    cannot.
    """
    retries = REACHABILITY_PROBE_RETRIES if retries is None else retries
    last: int | str = 0
    last_refused: str | None = None
    for _ in range(max(1, int(retries) + 1)):
        try:
            resp = send_fn("GET", url, {}, None) or {}
        except Exception as exc:
            last = type(exc).__name__
            last_refused = None
            continue
        refused = resp.get("refused")
        if refused:
            last = str(refused)
            last_refused = str(refused)
            continue
        try:
            status = int(resp.get("status") or 0)
        except (TypeError, ValueError):
            status = 0
        if status > 0:
            return {"reachable": True, "status": status, "refused": None}
        last = status
        last_refused = None
    return {"reachable": False, "status": last, "refused": last_refused}


def probe_lead_reachable(url: str, *, send_fn, retries: int | None = None,
                         absent_statuses=LEAD_ABSENT_STATUSES) -> dict:
    """Is a SPECIFIC endpoint worth spending a hunt LLM on? One GET through the
    caller's send_fn (same fail-closed egress guard + ROE header as probe_reachable).

    Unlike probe_reachable (host-root: ANY status = up, because a login wall proves the
    host answers), a lead probe is path-level: a 404/410 (`absent_statuses`) means the
    endpoint does not exist — an invented/hallucinated path, the documented
    `/api/front/v1/` failure mode that burned 39% of hunts on surface_reached=False —
    so `worth` is False and the hunt is skipped. ANY other HTTP status (200/301/401/403/
    405/5xx) proves the endpoint is present and worth hunting.

    A transport failure or an egress refusal is evidence about OUR transport, not the
    endpoint — it is INCONCLUSIVE: `worth` stays True (never skip a real lead because
    our own request failed) and `inconclusive` is set so the caller can tell it apart.
    An authoritative HTTP status short-circuits the retries (one 404 is believed); the
    retries exist only to ride out a transient transport hiccup.

    Returns {"worth": bool, "status": int | str, "refused": str | None,
             "inconclusive": bool}.
    """
    retries = REACHABILITY_PROBE_RETRIES if retries is None else retries
    last: int | str = 0
    last_refused: str | None = None
    for _ in range(max(1, int(retries) + 1)):
        try:
            resp = send_fn("GET", url, {}, None) or {}
        except Exception as exc:
            last = type(exc).__name__
            last_refused = None
            continue
        refused = resp.get("refused")
        if refused:
            last = str(refused)
            last_refused = str(refused)
            continue
        try:
            status = int(resp.get("status") or 0)
        except (TypeError, ValueError):
            status = 0
        if status > 0:
            # An authoritative HTTP status (incl. 404/410) answers the question now.
            return {"worth": status not in absent_statuses, "status": status,
                    "refused": None, "inconclusive": False}
        last = status
        last_refused = None
    # No positive HTTP status after the retries: a transport-level failure/refusal —
    # inconclusive, so hunt the lead anyway rather than skip it on our own fault.
    return {"worth": True, "status": last, "refused": last_refused,
            "inconclusive": True}
