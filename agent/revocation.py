"""Deterministic broken-session-revocation oracle (pillar-2: session/persistence).

The check, in pure code, over the existing replay harness:

  1. Replay a known authed request as the captured identity -> prove it reads as
     AUTHENTICATED (2xx + an identity signal: a live_marker, an owner-unique id
     reflected in the body, or simply "no login wall").
  2. Send the logout request for THAT SAME identity (our own test session — ROE:
     we only ever log out the agent's own registered account, never a victim's).
  3. Replay the SAME authed request with the SAME, now logged-out token.

Verdict: still AUTHENTICATED after logout (2xx + the same identity signal + a body
that still matches the pre-logout authed response) == CONFIRMED broken session
revocation. A token that correctly 401s / loses its identity signal after logout is
NOT confirmed.

FP-safety is structural:
  - the pre-logout request MUST have been authenticated, or we `ran=False` and never
    claim anything (can't prove a token "survives" logout if it never worked);
  - the logout request MUST have actually executed (non-refused, status < 400), or
    we `ran=False` (a 404 logout endpoint means we never logged out, so the token
    still working proves nothing);
  - the SAME `identity` object feeds both the pre- and post-logout replays, so the
    stale token is identical by construction (replay._inject_identity adds the same
    Cookie/auth headers each time);
  - a `strong` confirm additionally requires the post-logout body to still MATCH the
    authenticated pre-logout body (Jaccard >= BODY_SIM_THRESHOLD), so a bare marker
    echo on an otherwise-different page can never mint a false confirm.

Everything is deterministic and fail-safe (never raises); the live send_fn is the
same egress-gated, scope-checked transport the rest of the replay path uses, and
`replay.replay()` enforces the scope + destructive gates on every send. The 7-Q LLM
gate still owns the final promote — this module only produces the EVIDENCE.
"""
from __future__ import annotations

from urllib.parse import urlparse

from amaterasu.agent import diff as diff_mod
from amaterasu.agent import replay as replay_mod
from amaterasu.agent import session as session_mod
from amaterasu.agent.config import BODY_SIM_THRESHOLD, DENY_STATUS

VULN_CLASS = "broken-session-revocation"

# Logout-ish path tokens. Matched as a substring of a PATH SEGMENT (never the query
# string), so `/api/auth/logout`, `/rest/user/logout`, `/users/sign_out` all match
# while a benign `?redirect=/logout` does not drive discovery on its own. Generic —
# no target-specific endpoint is ever hardcoded.
_LOGOUT_TOKENS = ("logout", "signout", "sign-out", "log-out", "sign_out",
                  "log_out", "logoff", "signoff")

# Identity-bearing path hints for picking a read-only auth probe when several GET
# instances are captured. Generic across apps (a `/me`, `/whoami`, `/account`,
# `/profile`, `/session`, `/user` endpoint is the usual "who am I" surface).
_IDENTITY_HINTS = ("whoami", "/me", "/account", "/profile", "/self",
                   "/session", "/user", "/users/", "/api/me")


def _path_segments(url: str) -> list[str]:
    return [s for s in (urlparse(str(url or "")).path or "").split("/") if s]


def _is_logout_url(url: str) -> bool:
    return any(tok in seg.lower() for seg in _path_segments(url) for tok in _LOGOUT_TOKENS)


def find_logout_endpoint(instances, surface, scope_gate):
    """Discover the logout endpoint from captured instances + the surface worklist.
    Returns {"method", "url"} (preferring a POST — the real state-changing logout —
    over a GET to the same path) or None when none is in scope. Never raises."""
    found: dict[str, str] = {}   # url -> best method seen
    try:
        def _consider(url, method):
            url = str(url or "")
            if not url or not _is_logout_url(url):
                return
            try:
                if not scope_gate.allows(url):
                    return
            except Exception:
                return
            method = str(method or "GET").upper()
            # prefer a mutating method (the genuine logout action) over GET
            prev = found.get(url)
            if prev is None or (prev == "GET" and method != "GET"):
                found[url] = method

        for inst in instances or []:
            if isinstance(inst, dict):
                _consider(inst.get("url"), inst.get("method"))
        for it in surface or []:
            if isinstance(it, dict):
                _consider(it.get("url"), it.get("method"))
    except Exception:
        return None
    if not found:
        return None
    # Deterministic choice: POST endpoints first, then by url.
    best = sorted(found.items(), key=lambda kv: (kv[1] == "GET", kv[0]))[0]
    return {"method": best[1], "url": best[0]}


def _looks_identity(url: str) -> bool:
    low = str(url or "").lower()
    return any(h in low for h in _IDENTITY_HINTS)


def authed_probe_instance(ctx: dict, instances) -> dict | None:
    """Choose a read-only (GET) authed request whose response reveals auth state.
    Prefer a captured identity-bearing GET (`/me`, `/profile`, …); else the first
    captured GET; else fall back to the session's own probe_url (the session doctor's
    liveness endpoint). Returns an instance dict or None. Never raises."""
    gets = [i for i in (instances or [])
            if isinstance(i, dict)
            and str(i.get("method", "GET")).upper() == "GET"
            and str(i.get("url", "") or "").strip()]
    for i in gets:
        if _looks_identity(i.get("url", "")):
            return {"method": "GET", "url": str(i["url"]), "headers": {}, "body": None}
    if gets:
        i = gets[0]
        return {"method": "GET", "url": str(i["url"]), "headers": {}, "body": None}
    try:
        url = session_mod.probe_url(ctx or {})
    except Exception:
        url = ""
    if url:
        return {"method": "GET", "url": str(url), "headers": {}, "body": None}
    return None


def _authenticated(resp, *, marker: str, owner_toks: set) -> tuple[bool, str]:
    """Deterministic "this response reads as authenticated" predicate, with the
    reason it decided. Priority: explicit live_marker > owner-unique token reflected
    in the body > "2xx and no login wall" fallback."""
    if not isinstance(resp, dict) or resp.get("refused"):
        reason = (resp or {}).get("refused") if isinstance(resp, dict) else "no-response"
        return False, f"refused:{reason}"
    try:
        status = int(resp.get("status") or 0)
    except (TypeError, ValueError):
        status = 0
    if not (200 <= status < 300) or status in DENY_STATUS:
        return False, f"status-{status}"
    body = str(resp.get("body") or "")
    if marker:
        return (marker in body), ("marker-present" if marker in body else "marker-absent")
    if owner_toks:
        present = any(t in body for t in owner_toks)
        return present, ("owner-token-present" if present else "owner-token-absent")
    logged_out = session_mod._looks_logged_out(body)
    return (not logged_out), ("no-login-wall" if not logged_out else "login-wall")


def _result(*, ran, confirmed, confidence, reason, why, authed_instance,
            logout_instance, marker, pre=None, logout=None, post=None,
            body_sim=None) -> dict:
    def _status(r):
        try:
            return int((r or {}).get("status")) if isinstance(r, dict) else None
        except (TypeError, ValueError):
            return None
    return {
        "vuln_class": VULN_CLASS,
        "ran": bool(ran),
        "confirmed": bool(confirmed),
        "confidence": confidence,
        "reason": reason,
        "why": why,
        "url": str((authed_instance or {}).get("url", "")),
        "method": str((authed_instance or {}).get("method", "GET")).upper(),
        "logout_url": str((logout_instance or {}).get("url", "")),
        "marker": marker,
        "pre_status": _status(pre),
        "logout_status": _status(logout),
        "post_status": _status(post),
        "body_sim": body_sim,
        "identity": "",
    }


def check_revocation(*, authed_instance: dict, logout_instance: dict, identity,
                     scope_gate, send_fn, live_marker: str = "",
                     confirm: bool = True) -> dict:
    """Run the three-step revocation check (see module docstring). Pure wiring over
    replay.replay + the injected send_fn; never raises. Returns a verdict dict."""
    marker = str(live_marker or "").strip()
    try:
        owner_toks = diff_mod.owner_tokens(authed_instance or {})
    except Exception:
        owner_toks = set()

    def _replay(inst):
        try:
            return replay_mod.replay(inst, identity=identity, scope_gate=scope_gate,
                                     send_fn=send_fn, confirm=confirm)
        except Exception as exc:
            return {"refused": f"replay-error:{exc!r}"[:120]}

    # Step 1 — establish an AUTHENTICATED baseline with the live token.
    pre = _replay(authed_instance)
    pre_ok, pre_reason = _authenticated(pre, marker=marker, owner_toks=owner_toks)
    if not pre_ok:
        return _result(ran=False, confirmed=False, confidence="none",
                       reason=f"pre-logout-not-authenticated:{pre_reason}",
                       why=("cannot test revocation: the authed request was not "
                            f"authenticated before logout ({pre_reason})"),
                       authed_instance=authed_instance, logout_instance=logout_instance,
                       marker=marker, pre=pre)

    # Step 2 — log OUR OWN session out. Must actually execute.
    logout = _replay(logout_instance)
    logout_status = (logout or {}).get("status") if isinstance(logout, dict) else None
    try:
        ls = int(logout_status or 0)
    except (TypeError, ValueError):
        ls = 0
    if not isinstance(logout, dict) or logout.get("refused") or not (0 < ls < 400):
        reason = (logout or {}).get("refused") if isinstance(logout, dict) else "no-response"
        return _result(ran=False, confirmed=False, confidence="none",
                       reason=f"logout-not-executed:{reason or ls}",
                       why=("cannot test revocation: the logout request did not "
                            f"execute cleanly (status={ls}, refused={reason})"),
                       authed_instance=authed_instance, logout_instance=logout_instance,
                       marker=marker, pre=pre, logout=logout)

    # Step 3 — replay the SAME authed request with the SAME, now stale token.
    post = _replay(authed_instance)
    post_ok, post_reason = _authenticated(post, marker=marker, owner_toks=owner_toks)
    pre_body = str((pre or {}).get("body") or "")
    post_body = str((post or {}).get("body") or "")
    sim = round(diff_mod.body_similarity(pre_body, post_body), 3)

    if post_ok and sim >= BODY_SIM_THRESHOLD:
        return _result(ran=True, confirmed=True, confidence="strong",
                       reason="token-valid-after-logout",
                       why=("broken session revocation: the captured token still "
                            f"authenticated AFTER logout (post status "
                            f"{(post or {}).get('status')}, {post_reason}, body sim "
                            f"{sim:.2f} vs the pre-logout authed response) — the "
                            "server never invalidated the session"),
                       authed_instance=authed_instance, logout_instance=logout_instance,
                       marker=marker, pre=pre, logout=logout, post=post, body_sim=sim)

    # Correctly revoked, or inconclusive (auth signal present but body diverged) —
    # never a confirm.
    if post_ok:
        reason = "post-auth-but-body-diverged"
        why = (f"not confirmed: the post-logout response still read as authenticated "
               f"({post_reason}) but its body diverged from the pre-logout one "
               f"(sim {sim:.2f} < {BODY_SIM_THRESHOLD}) — too weak to claim")
    else:
        reason = f"token-correctly-revoked:{post_reason}"
        why = (f"session correctly revoked: the token no longer authenticated after "
               f"logout ({post_reason})")
    return _result(ran=True, confirmed=False, confidence="none", reason=reason,
                   why=why, authed_instance=authed_instance,
                   logout_instance=logout_instance, marker=marker, pre=pre,
                   logout=logout, post=post, body_sim=sim)


def run_host(host: str, *, apex_dir, scope_gate, send_fn, live_ctxs,
             surface=None, instances_fn=None, confirm: bool = True) -> list[dict]:
    """Drive the revocation check for one host across every live AuthContext.

    Degrades cleanly to `[]` (never raises) when there is no live session or no
    discoverable logout endpoint. `instances_fn(apex_dir, ctx_name) -> [instance,…]`
    is the injected capture source (default: crawl.load_instances). Returns one
    verdict dict per context actually tested (`ran` True or False), each tagged with
    the identity it ran as."""
    try:
        if not live_ctxs:
            return []
        if instances_fn is None:
            from amaterasu.agent import crawl as crawl_mod
            instances_fn = crawl_mod.load_instances

        def _load_instances(name):
            try:
                return instances_fn(apex_dir, name) or []
            except Exception:
                return []

        # Logout is a host-global endpoint — discover it from the union of every
        # live context's captured instances plus the discovered surface.
        all_instances: list = []
        for name in live_ctxs:
            all_instances.extend(_load_instances(name))
        logout = find_logout_endpoint(all_instances, surface, scope_gate)
        if logout is None:
            return []   # no discoverable logout -> cannot test; skip quietly

        logout_inst = {"method": logout["method"], "url": logout["url"],
                       "headers": {}, "body": None}
        out: list[dict] = []
        for name in live_ctxs:
            ctx = session_mod.load(apex_dir, name)
            if not ctx:
                continue
            instances = _load_instances(name)
            probe = authed_probe_instance(ctx, instances)
            if probe is None:
                continue
            res = check_revocation(
                authed_instance=probe, logout_instance=logout_inst, identity=ctx,
                scope_gate=scope_gate, send_fn=send_fn,
                live_marker=str(ctx.get("live_marker", "") or ""), confirm=confirm)
            res["identity"] = name
            out.append(res)
        return out
    except Exception as exc:  # fail-safe: a host's check never sinks the phase
        print(f"revocation: host {host} failed ({exc!r}); skipped")
        return []


def cases_to_surface(cases: list, host: str) -> list[dict]:
    """Map CONFIRMED revocation verdicts to blackboard surface items (same shape as
    replay.cases_to_surface). Only confirmed cases become surface; unconfirmed /
    not-ran verdicts stay telemetry-only. `source='revocation'` tags them so
    auth_hunt's authz worklist keeps them (see auth_hunt.authz_eligible)."""
    out: list[dict] = []
    for c in cases or []:
        if not (isinstance(c, dict) and c.get("confirmed")):
            continue
        out.append({"url": c.get("url", ""), "host": host,
                    "param": "", "vuln_class": VULN_CLASS,
                    "method": c.get("method", "GET"), "case": "revocation_case",
                    "source": "revocation", "auth_level": "authed",
                    "confidence": c.get("confidence", "strong"), "impact_tier": 2,
                    "rank_boost": 3, "why": c.get("why", "")})
    return out
