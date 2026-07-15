"""Provision Juice Shop AuthContexts for the eval's auth_hunt phase.

Register a user over LIVE HTTP (black-box-safe: a real attacker can register too),
log in for a JWT, and persist an AuthContext the orchestrator's auth_hunt reads from
`<apex_dir>/sessions/`. All network + persistence is injected so the unit tests are
offline and deterministic.
"""
from __future__ import annotations

import json
import urllib.request
from pathlib import Path

from amaterasu.agent import session as session_mod


def _default_http_post(url: str, payload: dict) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:  # noqa: S310
        return json.loads(r.read().decode("utf-8", "replace"))


def register_and_login(base: str, email: str, password: str, *, http_post) -> str:
    """Register (tolerating an already-exists failure), then log in. Return the JWT.
    Raises if login yields no token — a dead context must fail loudly, never seed."""
    try:
        http_post(f"{base}/api/Users",
                  {"email": email, "password": password, "passwordRepeat": password,
                   "securityQuestion": {"id": 1}, "securityAnswer": "eval"})
    except Exception:
        pass   # user already exists (DB persisted across a soft reset) — login gates
    body = http_post(f"{base}/rest/user/login", {"email": email, "password": password})
    token = ((body or {}).get("authentication") or {}).get("token")
    if not token:
        raise RuntimeError(f"Juice Shop login for {email} returned no token: {body!r}")
    return token


def build_context(name: str, base: str, token: str) -> dict:
    return {"name": name, "origin_apex": "localhost",
            "probe_url": f"{base}/rest/user/whoami",
            "cookies": {"token": token},
            "headers": {"Authorization": f"Bearer {token}"}}


def seed_contexts(apex_dir, base, users, *, http_post=_default_http_post,
                  save_fn=session_mod.save) -> list[str]:
    """Provision each (name, email, password) user and persist its AuthContext under
    `apex_dir/sessions`. Returns the seeded context names, in order."""
    names: list[str] = []
    for name, email, password in users:
        token = register_and_login(base, email, password, http_post=http_post)
        save_fn(Path(apex_dir), build_context(name, base, token))
        names.append(name)
    return names
