"""Tier-1 deterministic authenticated-session seeder.

Logs in over HTTP for each operator-supplied user (credentials.json) using a
data-driven login descriptor, and persists one AuthContext per user under
`<apex_dir>/sessions/` so the auth_hunt phase engages. Login only: this module
never registers accounts (a write; ROE). Pure apart from injected seams:
`send_fn(method, url, headers, body) -> {status, headers, body}` (the egress-proxied
sender) and `save_fn(apex_dir, ctx)` (session.save). Scope is checked fail-closed
through an injected `gate.allows`. Secrets (passwords, tokens, cookies) never appear
in a returned value or an emitted event.

Descriptor shape (data, never endpoint-specific code):
  {"method": "POST", "path": "/login", "content": "json"|"form",
   "fields": {"username": "<body key>", "password": "<body key>"},
   "extra": {...},
   "token": {"from": "json", "path": "a.b.token",
             "as_header": "Authorization: Bearer {token}", "as_cookie": "token"},
   "probe_path": "/whoami", "live_marker": ""}
"""
from __future__ import annotations

import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode, urljoin, urlsplit

from amaterasu.agent.config import SESSION_SEED_TIMEOUT_S

_SET_COOKIE_SPLIT = re.compile(r",\s*(?=[^;,\s]+=)")


class LoginError(RuntimeError):
    """A login that did not yield usable auth material. Messages are built from
    fixed text and HTTP status only, never from the request body or response."""


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _join(base: str, path: str) -> str:
    return urljoin((base or "").rstrip("/") + "/", str(path or "").lstrip("/"))


def build_login_request(descriptor: dict, base: str, user: dict):
    """-> (method, url, headers, body) for one user's login. Credentials are mapped
    into the body under the descriptor's field names."""
    d = descriptor or {}
    method = str(d.get("method") or "POST").upper()
    url = _join(base, d.get("path", ""))
    fields = d.get("fields") or {}
    payload = dict(d.get("extra") or {})
    for cred_key in ("username", "password"):
        target = fields.get(cred_key)
        if not target:
            raise LoginError(f"descriptor.fields has no mapping for {cred_key}")
        payload[str(target)] = str((user or {}).get(cred_key, ""))
    content = str(d.get("content") or "json").lower()
    if content == "json":
        headers = {"Content-Type": "application/json"}
        body = json.dumps(payload)
    elif content == "form":
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        body = urlencode(payload)
    else:
        raise LoginError("descriptor.content must be 'json' or 'form'")
    return method, url, headers, body


def _set_cookies(headers) -> dict:
    """Name->value pairs from Set-Cookie response headers (case-insensitive key)."""
    out: dict = {}
    for k, v in (headers or {}).items():
        if str(k).lower() != "set-cookie":
            continue
        raws = v if isinstance(v, (list, tuple)) else [v]
        for raw in raws:
            for seg in _SET_COOKIE_SPLIT.split(str(raw or "")):
                name, _, value = seg.split(";", 1)[0].strip().partition("=")
                if name.strip():
                    out[name.strip()] = value.strip()
    return out


def _token_value(tok: dict, body) -> str:
    if str(tok.get("from") or "json") != "json":
        raise LoginError("descriptor.token.from must be 'json'")
    path = str(tok.get("path") or "")
    if not path:
        return ""
    try:
        cur = json.loads(body or "")
    except (TypeError, ValueError):
        return ""
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return ""
        cur = cur[part]
    return cur if isinstance(cur, str) else ""


def extract_auth(descriptor: dict, resp: dict) -> dict:
    """-> {"cookies": {...}, "headers": {...}} from a login response. Raises LoginError
    on a non-2xx status, a missing token where one is declared, or no auth material."""
    d = descriptor or {}
    resp = resp or {}
    status = int(resp.get("status") or 0)
    if not 200 <= status < 300:
        raise LoginError(f"login returned HTTP {status}")
    cookies = _set_cookies(resp.get("headers"))
    headers: dict = {}
    tok = d.get("token") or {}
    if tok:
        token = _token_value(tok, resp.get("body"))
        if not token:
            raise LoginError("login response carried no token at descriptor.token.path")
        hdr = str(tok.get("as_header") or "")
        if hdr:
            name, _, tmpl = hdr.partition(":")
            if not name.strip() or not tmpl.strip():
                raise LoginError("descriptor.token.as_header must be 'Name: template'")
            headers[name.strip()] = tmpl.strip().replace("{token}", token)
        ck = str(tok.get("as_cookie") or "")
        if ck:
            cookies[ck] = token
    if not cookies and not headers:
        raise LoginError("login yielded no cookies or auth headers")
    return {"cookies": cookies, "headers": headers}


def build_context(name: str, origin_apex: str, descriptor: dict, base: str, auth: dict) -> dict:
    """AuthContext in the same shape browser.capture_session produces, plus the
    probe_url / live_marker the session doctor reads."""
    d = descriptor or {}
    return {"name": name, "origin_apex": origin_apex,
            "probe_url": _join(base, d.get("probe_path", "")),
            "live_marker": str(d.get("live_marker") or ""),
            "cookies": dict(auth.get("cookies") or {}),
            "headers": dict(auth.get("headers") or {}),
            "created_at": _now(),
            "note": "seeded by agent.login (Tier-1 HTTP login)"}


def load_descriptor_file(path) -> dict:
    """Operator override: a standalone JSON descriptor file (--login-descriptor)."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("login descriptor must be a JSON object")
    return data


def _emit(elog, type_: str, detail: dict) -> None:
    if elog is not None:
        elog.emit(type_, detail=detail)


def _bounded(fn, timeout: float):
    """Run fn() with a wall-clock bound. Raises LoginError on timeout; re-raises fn's
    own exception."""
    box: dict = {}

    def _run():
        try:
            box["r"] = fn()
        except Exception as exc:  # noqa: BLE001 - re-raised on the caller thread
            box["e"] = exc

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        raise LoginError(f"login timed out after {timeout}s")
    if "e" in box:
        raise box["e"]
    return box.get("r")


def _safe_name(label: str, idx: int) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]", "_", label or "").strip("._")[:64]
    return cleaned or f"seeded-user-{idx}"


def _unique_name(label: str, idx: int, seen: set[str]) -> str:
    """Filename-safe, not-yet-used session name for one user. A colliding label gets
    `-{idx}` appended (truncated so the total stays within the 64-char cap)."""
    base = _safe_name(label, idx)
    name, n = base, idx
    while name in seen:
        suffix = f"-{n}"
        name = base[: 64 - len(suffix)] + suffix
        n += 1
    return name


def seed_sessions(apex_dir, base: str, store: dict, descriptor: dict | None, *,
                  send_fn, save_fn, gate, elog=None, origin_apex: str | None = None,
                  timeout: float | None = None) -> list[str]:
    """Log in each user in `store` and save its AuthContext. Returns the saved context
    names. Fail-loud per user (a session_seed_failed event) but never raises: a user
    that fails is skipped and the others are still seeded. A login URL refused by the
    scope gate seeds nothing. `gate` is required: `None` is an immediate deny (no
    scope check can be skipped, no request is sent)."""
    origin = origin_apex or (urlsplit(base or "").hostname or "")
    timeout = SESSION_SEED_TIMEOUT_S if timeout is None else timeout
    if not descriptor:
        _emit(elog, "session_seed_failed", {"reason": "no login descriptor"})
        return []
    login_url = _join(base, descriptor.get("path", ""))
    if gate is None:
        _emit(elog, "session_seed_failed", {"reason": "no scope gate: refusing to seed"})
        return []
    if not gate.allows(login_url):
        _emit(elog, "session_seed_failed",
              {"reason": "login url out of scope", "url_host": urlsplit(login_url).hostname or ""})
        return []
    names: list[str] = []
    seen: set[str] = set()
    users = (store or {}).get("users") or []
    for i, user in enumerate(users):
        label = str((user or {}).get("label") or "")
        # Distinct per user, so two colliding labels never overwrite each other's session.
        name = _unique_name(label, i, seen)
        seen.add(name)
        try:
            method, url, headers, body = build_login_request(descriptor, base, user)
            resp = _bounded(lambda: send_fn(method, url, headers, body), timeout)
            if not isinstance(resp, dict):
                raise LoginError("no response from login endpoint")
            if resp.get("refused"):
                # Only the category (text before ':') — the rest may echo request data.
                category = str(resp["refused"]).split(":", 1)[0][:40]
                raise LoginError(f"login request refused: {category}")
            auth = extract_auth(descriptor, resp)
            ctx = build_context(name, origin, descriptor, base, auth)
            save_fn(Path(apex_dir), ctx)
            names.append(name)
        except LoginError as exc:
            _emit(elog, "session_seed_failed", {"label": label, "reason": str(exc)[:200]})
        except Exception as exc:  # noqa: BLE001 - never let one user abort the seed
            _emit(elog, "session_seed_failed", {"label": label, "reason": type(exc).__name__})
    if names:
        _emit(elog, "session_seeded", {"names": names, "count": len(names)})
    return names
