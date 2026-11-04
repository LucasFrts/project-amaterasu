"""Provision Juice Shop AuthContexts for the eval's auth_hunt phase.

Register a user over LIVE HTTP (black-box-safe: a real attacker can register too),
log in for a JWT, and persist an AuthContext the orchestrator's auth_hunt reads from
`<apex_dir>/sessions/`. All network + persistence is injected so the unit tests are
offline and deterministic.
"""
from __future__ import annotations

import ipaddress
import json
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from amaterasu.agent import login as login_mod
from amaterasu.agent import session as session_mod
from amaterasu.agent.scope_gate import ScopeGate

# Juice Shop's login shape as DATA for the generic Tier-1 seeder (agent/login.py).
JUICE_SHOP_LOGIN = {
    "method": "POST", "path": "/rest/user/login", "content": "json",
    "fields": {"username": "email", "password": "password"}, "extra": {},
    "token": {"from": "json", "path": "authentication.token",
              "as_header": "Authorization: Bearer {token}", "as_cookie": "token"},
    "probe_path": "/rest/user/whoami",
    # The eval registers its own users, so it never needs the session doctor's
    # "200 and no login word in the body" heuristic -- it knows a substring that
    # `/rest/user/whoami` returns only when the request carried THOSE credentials.
    # With a marker set, `session.session_probe` uses it as the SOLE test.
    # (The heuristic itself used to invert on this very response: it substring-
    # matched "login" inside `lastLoginIp`, an authenticated-only field, so every
    # live eval session read as stale and `auth_hunt` no-op'd on every run.)
    "live_marker": "@juice.sh",
}


def assert_loopback_base(base: str) -> None:
    """Refuse any eval base URL that is not loopback. The eval target is always the
    local Juice Shop; a non-loopback base would send credentialed registrations and
    logins from the bare host IP to a real target. Raises ValueError before any request."""
    host = (urlsplit(base or "").hostname or "").lower()
    if host == "localhost":
        return
    try:
        if ipaddress.ip_address(host).is_loopback:
            return
    except ValueError:
        pass
    raise ValueError(f"eval base must be loopback (localhost/127.0.0.1/::1); refusing {host!r}")


def _default_http_post(url: str, payload: dict) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:  # noqa: S310
        return json.loads(r.read().decode("utf-8", "replace"))


def _register(base: str, email: str, password: str, *, http_post) -> None:
    """Register (tolerating an already-exists failure). Eval-only write."""
    try:
        http_post(f"{base}/api/Users",
                  {"email": email, "password": password, "passwordRepeat": password,
                   "securityQuestion": {"id": 1}, "securityAnswer": "eval"})
    except Exception:
        pass   # user already exists (DB persisted across a soft reset) — login gates


def register_and_login(base: str, email: str, password: str, *, http_post) -> str:
    """Register (tolerating an already-exists failure), then log in. Return the JWT.
    Raises if login yields no token — a dead context must fail loudly, never seed."""
    _register(base, email, password, http_post=http_post)
    body = http_post(f"{base}/rest/user/login", {"email": email, "password": password})
    token = ((body or {}).get("authentication") or {}).get("token")
    if not token:
        raise RuntimeError(f"Juice Shop login for {email} returned no token: {body!r}")
    return token


def build_context(name: str, base: str, token: str) -> dict:
    """Juice Shop AuthContext via the shared Tier-1 shape (agent/login.build_context)."""
    return login_mod.build_context(
        name, "localhost", JUICE_SHOP_LOGIN, base,
        {"cookies": {"token": token}, "headers": {"Authorization": f"Bearer {token}"}})


def _json_send(http_post):
    """Adapt the eval's http_post(url, payload)->dict to the seeder's send_fn seam."""
    def send(method, url, headers, body):
        try:
            payload = json.loads(body) if body else {}
            return {"status": 200, "headers": {}, "body": json.dumps(http_post(url, payload))}
        except Exception as exc:  # noqa: BLE001 - surfaced as a refused send
            return {"status": 0, "headers": {}, "body": "",
                    "refused": f"send-error:{type(exc).__name__}"}
    return send


def seed_contexts(apex_dir, base, users, *, http_post=_default_http_post,
                  save_fn=session_mod.save) -> list[str]:
    """Provision each (name, email, password) user and persist its AuthContext under
    `apex_dir/sessions`. Returns the seeded context names, in order. Registration is
    the eval's own write; the login + context build is the shared seeder's. Raises if
    any user fails to seed — a partial eval context set must never run. Raises
    ValueError, before any request, if `base` is not loopback."""
    assert_loopback_base(base)
    for _name, email, password in users:
        _register(base, email, password, http_post=http_post)
    store = {"users": [{"label": n, "username": e, "password": p} for n, e, p in users]}
    names = login_mod.seed_sessions(
        apex_dir, base, store, JUICE_SHOP_LOGIN, send_fn=_json_send(http_post),
        save_fn=save_fn, origin_apex="localhost",
        gate=ScopeGate(["localhost"], []))
    if len(names) != len(users):
        raise RuntimeError(f"Juice Shop auth seeding incomplete: {len(names)}/{len(users)} contexts")
    return names
