"""Browser in-page-fetch transport for auth_hunt (design 2026-07-10). A send_fn with
the SAME contract as replay.build_send_fn, but each request runs as an in-page fetch()
in a CF-challenge-passed, per-identity browser context — the only transport that beats
Cloudflare bot management (a raw HTTP client cannot solve the JS challenge). Pure +
seam-injected: unit-tested with fake backends, no live browser."""
from __future__ import annotations

import json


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


def _parse_cookie_header(header_val: str) -> dict:
    """Parse a 'Set-Cookie' or 'Cookie' header string into a dict of name:value pairs.

    Handles formats like 'a=1; b=2' (Cookie header) or 'sessionid=xyz; Path=/; HttpOnly'
    (Set-Cookie header, extracts only the name=value part).
    """
    out = {}
    for part in (header_val or "").split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, _, v = part.partition("=")
        out[k.strip()] = v.strip()
    return out


def _fetch_js(method: str, url: str, headers: dict, body) -> str:
    """Function expression: fetch url as the context identity, return a JSON string.

    Returns an async function expression (no function name) that:
    - Fetches the given url with credentials:'include' (browser context owns cookies)
    - Excludes the Cookie header (browsers forbid setting it via fetch; context jar owns it)
    - Includes all other headers
    - Includes the body for POST/PUT/PATCH
    - Returns JSON {status: int, body: str, headers: {}} or {status: 0, error: str}

    Used by chrome-devtools-mcp evaluate_script(function=...) to run in-page.
    """
    hdrs = {k: v for k, v in (headers or {}).items() if k.lower() != "cookie"}
    payload = {"method": method.upper(), "url": url, "headers": hdrs, "body": body}
    # embed as a JSON literal the browser reads; keeps quoting correct for any body.
    lit = json.dumps(payload)
    return (
        "async () => {\n"
        f"  const p = {lit};\n"
        "  try {\n"
        "    const init = {method: p.method, headers: p.headers, credentials: 'include'};\n"
        "    if (p.body !== null && p.body !== undefined) init.body = p.body;\n"
        "    const r = await fetch(p.url, init);\n"
        "    const t = await r.text();\n"
        "    return JSON.stringify({status: r.status, body: t, headers: {}});\n"
        "  } catch (e) {\n"
        "    return JSON.stringify({status: 0, error: String(e)});\n"
        "  }\n"
        "}"
    )


def make_browser_send_fn(backends_by_cookie: dict):
    """send_fn(method,url,headers,body) that runs each request as an in-page fetch in
    the identity's warmed browser context, routed by the injected Cookie value.
    Fail-closed: an unknown identity is refused, never sent."""
    def _refused(reason):
        return {"status": 0, "headers": {}, "body": "", "refused": reason}

    def send_fn(method, url, headers, body):
        cookies = _parse_cookie_header((headers or {}).get("Cookie", ""))
        backend = None
        for v in cookies.values():
            if v in backends_by_cookie:
                backend = backends_by_cookie[v]
                break
        if backend is None:
            return _refused("no-identity-context")
        try:
            raw = backend.evaluate(_fetch_js(method, url, headers or {}, body))
            data = json.loads(raw)
        except Exception:
            return _refused("browser-eval-error")
        if not isinstance(data, dict) or (data.get("status", 0) == 0 and "error" in data):
            return _refused("browser-eval-error")
        return {"status": int(data.get("status", 0)), "headers": {},
                "body": str(data.get("body", "") or "")}
    return send_fn
