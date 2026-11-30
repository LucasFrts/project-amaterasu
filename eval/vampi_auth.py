"""Provision VAmPI AuthContexts for the eval's auth_hunt phase (the JWT-bearer analog
of juiceshop_auth).

VAmPI is token-only: `POST /users/v1/login` returns `{"auth_token": "<JWT>"}` and the
authed surface is reached with `Authorization: Bearer <JWT>` (no session cookie). We
register each eval user over LIVE HTTP (black-box-safe: a real attacker can register
too), log in for the JWT, and persist one AuthContext per user under `<apex_dir>/sessions/`
so the orchestrator's auth_hunt engages the cross-account authz surface (BOLA on
`/books/v1/{title}`, BFLA on `/users/v1/{username}/password`) it otherwise cannot test.

Liveness: the probe is `GET /me`, which returns the *authed* user's own
`{"email": "...@eval.test"}` on 200 and 401 unauth — so `@eval.test` (the shared email
domain of the seeded users) is a `live_marker` that appears ONLY when a request carried
a real eval token. With a marker set, `session.session_probe` uses it as the SOLE test
and never consults the "200 and no login word" heuristic.

All network + persistence is injected so the unit tests are offline and deterministic.
The loopback guard and the generic HTTP seams are shared with juiceshop_auth (same
eval-only invariant: credentialed registrations/logins never leave the local host).
"""
from __future__ import annotations

from amaterasu.agent import login as login_mod
from amaterasu.agent import session as session_mod
from amaterasu.agent.scope_gate import ScopeGate
# Generic, target-agnostic seams — reused so the loopback guard and the
# http_post->send_fn adapter have ONE definition across the eval adapters.
from amaterasu.eval.juiceshop_auth import (assert_loopback_base, _default_http_post,
                                           _json_send)

# VAmPI's login shape as DATA for the generic Tier-1 seeder (agent/login.py).
VAMPI_LOGIN = {
    "method": "POST", "path": "/users/v1/login", "content": "json",
    "fields": {"username": "username", "password": "password"}, "extra": {},
    "token": {"from": "json", "path": "auth_token",
              "as_header": "Authorization: Bearer {token}"},   # bearer-only, no cookie
    "probe_path": "/me",
    "live_marker": "@eval.test",
}

# (session_name, username, password, email). Distinct usernames so cross-account vulns
# EXIST; the shared @eval.test email domain is the live_marker (echoed by /me).
VAMPI_USERS = [
    ("eval-user-a", "eval_a", "evalPassw0rd!A", "eval_a@eval.test"),
    ("eval-user-b", "eval_b", "evalPassw0rd!B", "eval_b@eval.test"),
]


def _register(base: str, username: str, password: str, email: str, *, http_post) -> None:
    """Register (tolerating an already-exists failure). Eval-only write."""
    try:
        http_post(f"{base}/users/v1/register",
                  {"username": username, "password": password, "email": email})
    except Exception:
        pass   # user already exists (DB persisted across a soft reset) — login gates


def register_and_login(base: str, username: str, password: str, email: str,
                       *, http_post=_default_http_post) -> str:
    """Register (tolerating an already-exists failure), then log in. Return the JWT.
    Raises if login yields no token — a dead context must fail loudly, never seed."""
    _register(base, username, password, email, http_post=http_post)
    body = http_post(f"{base}/users/v1/login", {"username": username, "password": password})
    token = (body or {}).get("auth_token")
    if not token:
        raise RuntimeError(f"VAmPI login for {username} returned no auth_token: {body!r}")
    return token


def build_context(name: str, base: str, token: str) -> dict:
    """VAmPI AuthContext via the shared Tier-1 shape (agent/login.build_context)."""
    return login_mod.build_context(
        name, "localhost", VAMPI_LOGIN, base,
        {"headers": {"Authorization": f"Bearer {token}"}})


def seed_contexts(apex_dir, base, users, *, http_post=_default_http_post,
                  save_fn=session_mod.save) -> list[str]:
    """Provision each (name, username, password, email) user and persist its AuthContext
    under `apex_dir/sessions`. Returns the seeded context names, in order. Registration
    is the eval's own write; the login + context build is the shared seeder's. Raises if
    any user fails to seed — a partial eval context set must never run. Raises ValueError,
    before any request, if `base` is not loopback."""
    assert_loopback_base(base)
    for _name, username, password, email in users:
        _register(base, username, password, email, http_post=http_post)
    store = {"users": [{"label": n, "username": un, "password": pw}
                       for n, un, pw, _em in users]}
    names = login_mod.seed_sessions(
        apex_dir, base, store, VAMPI_LOGIN, send_fn=_json_send(http_post),
        save_fn=save_fn, origin_apex="localhost",
        gate=ScopeGate(["localhost"], []))
    if len(names) != len(users):
        raise RuntimeError(f"VAmPI auth seeding incomplete: {len(names)}/{len(users)} contexts")
    return names
