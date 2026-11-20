"""Deterministic session-fixation oracle (pillar-2: session/identity).

The mirror image of `agent/revocation.py`: revocation tests the LOGOUT boundary
(does a token survive logout?); fixation tests the LOGIN boundary (does the session
id survive, un-rotated, across the unauthenticated->authenticated transition?).

Session fixation == the session identifier is NOT rotated at login. The check, in
pure code, over the existing replay harness:

  1. Capture the session id a server issues to an UNAUTHENTICATED client: replay a
     read-only probe as unauth (identity=None) and read the pre-auth `Set-Cookie`
     session id value.
  2. Prove that pre-auth id is NOT authenticated yet: replay an auth-revealing probe
     carrying ONLY that captured id. It must read as NOT authenticated — else it was
     already a live session and there is nothing to fix.
  3. Authenticate WHILE holding that same pre-auth id active: drive the login request
     (our OWN test credentials — ROE: we only ever log in the agent's own account)
     with the captured id injected as its session cookie. Login must actually execute.
  4. Replay the SAME auth-revealing probe with the SAME, still-pre-auth id value.

Verdict: the identical pre-auth id value now reads as AUTHENTICATED, AND the server
did not rotate it at login == CONFIRMED session fixation. A server that issues a FRESH
id at login (a new Set-Cookie value) leaves the old pre-auth value unauthenticated
and is NOT confirmed.

FP-safety is structural:
  - the SAME captured pre-auth value feeds step 2 AND step 4 (one synthetic identity
    carrying exactly {session_cookie: pre_value}), so "a cookie exists" can never mint
    a confirm — it must be the IDENTICAL id value;
  - step 2 proves the id was NOT authenticated BEFORE login (issued pre-auth); step 4
    proves it IS authenticated AFTER — the only thing that changed between them is the
    login that happened while that id was active;
  - a rotation is detected two ways: explicitly, when the login response's Set-Cookie
    re-issues the session cookie with a DIFFERENT value, and implicitly, because a
    rotated server would leave the old pre-auth value unauthenticated in step 4. Either
    one blocks the confirm;
  - when a real authenticated baseline is available (run_host passes the live ctx),
    a `strong` confirm additionally requires step 4's body to MATCH that genuine authed
    response (Jaccard >= BODY_SIM_THRESHOLD), so a bare marker echo on an otherwise
    different page can never mint a false confirm.

Everything is deterministic and fail-safe (never raises); the live send_fn is the
same egress-gated, scope-checked transport the rest of the replay path uses, and
`replay.replay()` enforces the scope + destructive gates on every send. The 7-Q LLM
gate still owns the final promote — this module only produces the EVIDENCE.
"""
from __future__ import annotations

from urllib.parse import urlsplit

from amaterasu.agent import credentials as credentials_mod
from amaterasu.agent import diff as diff_mod
from amaterasu.agent import login as login_mod
from amaterasu.agent import replay as replay_mod
from amaterasu.agent import session as session_mod
from amaterasu.agent.config import BODY_SIM_THRESHOLD, DENY_STATUS

VULN_CLASS = "session-fixation"

# Session-id cookie-name hints. Matched as a substring of the cookie NAME (never a
# value), generic across stacks (PHPSESSID/JSESSIONID/ASP.NET_SessionId/connect.sid/
# a bare `session`/`sid`/`sso`/`auth*`). Deliberately excludes a generic "token"
# (would wrongly grab a CSRF `csrftoken`) — a CSRF/XSRF cookie is never a session id.
_SESSION_COOKIE_TOKENS = ("session", "sess", "sid", "sso", "jsession",
                          "phpsessid", "asp.net_sessionid", "connect.sid", "auth")


def _is_session_name(name: str) -> bool:
    low = str(name or "").lower()
    if "csrf" in low or "xsrf" in low:   # never a session id, whatever else it says
        return False
    return any(tok in low for tok in _SESSION_COOKIE_TOKENS)


def pick_session_cookie(preauth_cookies: dict, *, authed_cookie_names=None,
                        explicit: str | None = None) -> str | None:
    """Choose which pre-auth Set-Cookie is the session id to test. Priority:
    an explicit name (only if it was actually issued pre-auth); a name that ALSO
    appears among the known authenticated cookies (strongest — same cookie seen
    anonymous and authed); a session-ish name; the lone pre-auth cookie. Returns
    None when nothing qualifies or the choice is ambiguous (never guesses — a wrong
    guess would misattribute the whole verdict). Never raises."""
    try:
        names = [n for n in (preauth_cookies or {}).keys() if n]
    except Exception:
        return None
    if not names:
        return None
    if explicit:
        return explicit if explicit in (preauth_cookies or {}) else None
    authed = {str(n) for n in (authed_cookie_names or set())}
    if authed:
        inter = [n for n in names if n in authed]
        if inter:
            sess = [n for n in inter if _is_session_name(n)]
            return sorted(sess or inter)[0]
    sess = [n for n in names if _is_session_name(n)]
    if sess:
        return sorted(sess)[0]
    if len(names) == 1:
        return names[0]
    return None   # 2+ non-session-ish cookies, none authed-correlated -> don't guess


def _cookie_identity(name: str, value: str) -> dict:
    """A minimal AuthContext carrying exactly one session cookie — consumed unchanged
    by replay._inject_identity via session.header_args (which reads `cookies`)."""
    return {"name": "fixation-preauth", "cookies": {name: value}}


def _authenticated(resp, *, marker: str, owner_toks: set) -> tuple[bool, str]:
    """Deterministic "this response reads as authenticated" predicate (identical shape
    to revocation._authenticated). Priority: explicit live_marker > owner-unique token
    reflected in the body > "2xx and no login wall" fallback."""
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


def find_login_request(store: dict, base: str, scope_gate) -> dict | None:
    """Build the driveable login request from the operator's credentials vault (the
    fixation analog of revocation.find_logout_endpoint — it "finds" how to log in).
    Needs a `login` descriptor + at least one user in credentials.json. Returns
    {"method","url","headers","body"} with our own credentials mapped into the body,
    or None when there is no descriptor/user or the login URL is out of scope. Never
    raises. Secrets live only inside the returned body, never logged by this module."""
    try:
        descriptor = credentials_mod.login_descriptor(store)
        user = credentials_mod.pick(store)
        if not descriptor or not user:
            return None
        method, url, headers, body = login_mod.build_login_request(descriptor, base, user)
    except Exception:
        return None
    try:
        if not scope_gate.allows(url):
            return None
    except Exception:
        return None
    return {"method": method, "url": url, "headers": dict(headers or {}), "body": body}


def _result(*, ran, confirmed, confidence, reason, why, authed_instance,
            login_request, session_cookie="", rotated=False, pre_auth=None,
            login=None, post=None, body_sim=None) -> dict:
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
        "login_url": str((login_request or {}).get("url", "")),
        "session_cookie": session_cookie,
        "rotated": bool(rotated),
        "pre_auth_status": _status(pre_auth),
        "login_status": _status(login),
        "post_status": _status(post),
        "body_sim": body_sim,
        "identity": "",
    }


def check_fixation(*, preauth_instance: dict, authed_instance: dict,
                   login_request: dict, scope_gate, send_fn, live_marker: str = "",
                   session_cookie: str | None = None, authed_identity=None,
                   authed_cookie_names=None, confirm: bool = True) -> dict:
    """Run the four-step fixation check (see module docstring). Pure wiring over
    replay.replay + the injected send_fn; never raises. Returns a verdict dict."""
    marker = str(live_marker or "").strip()
    try:
        owner_toks = diff_mod.owner_tokens(authed_instance or {})
    except Exception:
        owner_toks = set()

    def _replay(inst, identity, *, conf=False):
        try:
            return replay_mod.replay(inst, identity=identity, scope_gate=scope_gate,
                                     send_fn=send_fn, confirm=conf)
        except Exception as exc:
            return {"refused": f"replay-error:{exc!r}"[:120]}

    def _fail(reason, why, **kw):
        return _result(ran=False, confirmed=False, confidence="none", reason=reason,
                       why=why, authed_instance=authed_instance,
                       login_request=login_request, **kw)

    # Step 1 — capture the pre-auth (anonymous) session id.
    pre = _replay(preauth_instance, None)
    if not isinstance(pre, dict) or pre.get("refused"):
        return _fail(f"preauth-probe-refused:{(pre or {}).get('refused')}",
                     "cannot test fixation: the unauthenticated pre-auth probe was "
                     "refused (scope/egress gate or transport)", pre_auth=pre)
    try:
        preauth_cookies = login_mod._set_cookies(pre.get("headers"))
    except Exception:
        preauth_cookies = {}
    name = pick_session_cookie(preauth_cookies, authed_cookie_names=authed_cookie_names,
                               explicit=session_cookie)
    if not name:
        return _fail("no-preauth-session",
                     "cannot test fixation: the server issued no identifiable "
                     "pre-auth session cookie to fix", pre_auth=pre)
    pre_value = str(preauth_cookies.get(name, "") or "")
    if not pre_value:
        return _fail("no-preauth-session",
                     "cannot test fixation: the pre-auth session cookie carried no value",
                     session_cookie=name, pre_auth=pre)
    fixed_identity = _cookie_identity(name, pre_value)

    # Step 2 — the pre-auth id must NOT already authenticate (else nothing to fix).
    pre_auth_probe = _replay(authed_instance, fixed_identity)
    pre_ok, pre_reason = _authenticated(pre_auth_probe, marker=marker, owner_toks=owner_toks)
    if pre_ok:
        return _fail(f"preauth-already-authenticated:{pre_reason}",
                     "cannot test fixation: the pre-auth id was ALREADY authenticated "
                     f"before login ({pre_reason}) — probe may be public or the server "
                     "pre-authenticates anon sessions", session_cookie=name,
                     pre_auth=pre_auth_probe)

    # Optional authed baseline (a real, known-good authed response) for the body guard.
    baseline_body = None
    if authed_identity:
        base_resp = _replay(authed_instance, authed_identity)
        base_ok, _ = _authenticated(base_resp, marker=marker, owner_toks=owner_toks)
        if base_ok:
            baseline_body = str((base_resp or {}).get("body") or "")

    # Step 3 — authenticate WHILE holding the captured pre-auth id active.
    login_inst = {"method": str(login_request.get("method", "POST")).upper(),
                  "url": str(login_request.get("url", "") or ""),
                  "headers": dict(login_request.get("headers") or {}),
                  "body": login_request.get("body")}
    login = _replay(login_inst, fixed_identity, conf=confirm)
    login_status = (login or {}).get("status") if isinstance(login, dict) else None
    try:
        ls = int(login_status or 0)
    except (TypeError, ValueError):
        ls = 0
    if not isinstance(login, dict) or login.get("refused") or not (200 <= ls < 300):
        reason = (login or {}).get("refused") if isinstance(login, dict) else "no-response"
        return _fail(f"login-not-executed:{reason or ls}",
                     "cannot test fixation: the login request did not execute cleanly "
                     f"(status={ls}, refused={reason})", session_cookie=name,
                     pre_auth=pre_auth_probe, login=login)

    # Rotation, detected explicitly: did login re-issue the session cookie with a NEW
    # value? A correctly-behaving server rotates the id here.
    try:
        login_set = login_mod._set_cookies(login.get("headers"))
    except Exception:
        login_set = {}
    rotated = name in login_set and str(login_set.get(name, "")) != pre_value

    # Step 4 — replay the auth probe with the SAME, still-pre-auth id value.
    post = _replay(authed_instance, fixed_identity)
    post_ok, post_reason = _authenticated(post, marker=marker, owner_toks=owner_toks)
    post_body = str((post or {}).get("body") or "")
    sim = (round(diff_mod.body_similarity(baseline_body, post_body), 3)
           if baseline_body is not None else None)

    if rotated:
        return _result(ran=True, confirmed=False, confidence="none",
                       reason="session-rotated-at-login",
                       why=("session correctly rotated: login issued a FRESH value for "
                            f"the `{name}` cookie, so the pre-auth id is replaced (no "
                            "fixation)"),
                       authed_instance=authed_instance, login_request=login_request,
                       session_cookie=name, rotated=True, pre_auth=pre_auth_probe,
                       login=login, post=post, body_sim=sim)

    if post_ok and (sim is None or sim >= BODY_SIM_THRESHOLD):
        return _result(ran=True, confirmed=True, confidence="strong",
                       reason="preauth-id-authenticated-after-login",
                       why=("session fixation: the SAME pre-auth `" + name + "` id "
                            f"value authenticated AFTER login (post status "
                            f"{(post or {}).get('status')}, {post_reason}"
                            + (f", body sim {sim:.2f} vs the genuine authed response"
                               if sim is not None else "")
                            + ") and the server never rotated the id at login"),
                       authed_instance=authed_instance, login_request=login_request,
                       session_cookie=name, rotated=False, pre_auth=pre_auth_probe,
                       login=login, post=post, body_sim=sim)

    # Rotated-by-behavior (old value no longer authenticates), or inconclusive (authed
    # but body diverged from the genuine authed baseline) — never a confirm.
    if post_ok:
        reason = "post-auth-but-body-diverged"
        why = (f"not confirmed: the pre-auth id read as authenticated after login "
               f"({post_reason}) but its body diverged from the genuine authed response "
               f"(sim {sim} < {BODY_SIM_THRESHOLD}) — too weak to claim")
    else:
        reason = f"session-rotated:{post_reason}"
        why = (f"session not fixated: the pre-auth id did NOT authenticate after login "
               f"({post_reason}) — the server rotated the id at the login boundary")
    return _result(ran=True, confirmed=False, confidence="none", reason=reason,
                   why=why, authed_instance=authed_instance, login_request=login_request,
                   session_cookie=name, rotated=False, pre_auth=pre_auth_probe,
                   login=login, post=post, body_sim=sim)


def _probe_instance(url: str) -> dict:
    return {"method": "GET", "url": str(url or ""), "headers": {}, "body": None}


def run_host(host: str, *, apex_dir, scope_gate, send_fn, live_ctxs,
             surface=None, credentials_store=None, confirm: bool = True) -> list[dict]:
    """Drive the fixation check for one host. Needs a driveable login flow (a `login`
    descriptor + credentials in credentials.json); degrades cleanly to `[]` (never
    raises) when there is none, or when neither a live session nor credentials exist.

    When live AuthContexts exist, each is used to source the auth-revealing probe
    (its probe_url), the session-cookie name (its authenticated cookie names) and the
    live_marker, and to establish the genuine authed baseline for the body guard; a
    fresh login is then driven to demonstrate (non-)rotation. With no live context the
    check still runs from credentials alone (descriptor probe_path, auto-detected
    session cookie). Returns one verdict dict per pass, tagged with its identity."""
    try:
        base = "https://" + str(host or "").strip()
        store = credentials_store if credentials_store is not None else credentials_mod.load(apex_dir)
        login_request = find_login_request(store, base, scope_gate)
        if login_request is None:
            return []   # no driveable login flow -> cannot test fixation; skip quietly
        descriptor = credentials_mod.login_descriptor(store) or {}
        probe_path = str(descriptor.get("probe_path", "") or "")

        out: list[dict] = []
        contexts = list(live_ctxs) if live_ctxs else [None]
        for name in contexts:
            if name:
                ctx = session_mod.load(apex_dir, name)
                if not ctx:
                    continue
                probe = _probe_instance(session_mod.probe_url(ctx))
                marker = str(ctx.get("live_marker", "") or "")
                authed_names = set((ctx.get("cookies") or {}).keys())
                authed_identity = ctx
            else:
                probe_url = login_mod._join(base, probe_path) if probe_path else base.rstrip("/") + "/"
                probe = _probe_instance(probe_url)
                marker = str(descriptor.get("live_marker", "") or "")
                authed_names = None
                authed_identity = None
            preauth = _probe_instance(probe["url"])
            res = check_fixation(
                preauth_instance=preauth, authed_instance=probe,
                login_request=login_request, scope_gate=scope_gate, send_fn=send_fn,
                live_marker=marker, authed_identity=authed_identity,
                authed_cookie_names=authed_names, confirm=confirm)
            res["identity"] = name or "credentials"
            out.append(res)
        return out
    except Exception as exc:  # fail-safe: a host's check never sinks the phase
        print(f"session_fixation: host {host} failed ({exc!r}); skipped")
        return []


def cases_to_surface(cases: list, host: str) -> list[dict]:
    """Map CONFIRMED fixation verdicts to blackboard surface items (same shape as
    revocation.cases_to_surface). Only confirmed cases become surface; unconfirmed /
    not-ran verdicts stay telemetry-only. `source='session-fixation'` tags them so
    auth_hunt's authz worklist keeps them (see auth_hunt.authz_eligible)."""
    out: list[dict] = []
    for c in cases or []:
        if not (isinstance(c, dict) and c.get("confirmed")):
            continue
        out.append({"url": c.get("url", ""), "host": host,
                    "param": "", "vuln_class": VULN_CLASS,
                    "method": c.get("method", "GET"), "case": "session_fixation_case",
                    "source": "session-fixation", "auth_level": "authed",
                    "confidence": c.get("confidence", "strong"), "impact_tier": 2,
                    "rank_boost": 3, "why": c.get("why", "")})
    return out
