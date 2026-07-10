"""Browser in-page-fetch transport for auth_hunt (design 2026-07-10). A send_fn with
the SAME contract as replay.build_send_fn, but each request runs as an in-page fetch()
in a CF-challenge-passed, per-identity browser context — the only transport that beats
Cloudflare bot management (a raw HTTP client cannot solve the JS challenge). Pure +
seam-injected: unit-tested with fake backends, no live browser."""
from __future__ import annotations


def identity_cookie_value(ctx: dict,
                          *, prefer: tuple = ("stripchat_com_sessionId",)) -> str | None:
    """The cookie value the router keys an AuthContext on: the first `prefer` cookie
    present, else the first non-empty cookie value, else None."""
    cookies = (ctx or {}).get("cookies") or {}
    for name in prefer:
        v = cookies.get(name)
        if v:
            return str(v)
    for _, v in cookies.items():
        if v:
            return str(v)
    return None
