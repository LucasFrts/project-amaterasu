"""AuthContext: a per-apex authenticated session (cookies + headers) captured
once and injected into every in-scope outbound request. Pure + file-backed; no
network. Secrets are scrubbed from telemetry via scrub()."""
from __future__ import annotations

import re
import json
import os
import time
from pathlib import Path
from urllib.parse import urlparse


def _sessions_dir(apex_dir: Path) -> Path:
    return Path(apex_dir) / "sessions"


def save(apex_dir: Path, ctx: dict) -> Path:
    d = _sessions_dir(apex_dir)
    d.mkdir(parents=True, exist_ok=True)
    p = d / f"{ctx['name']}.json"
    p.write_text(json.dumps(ctx, indent=2), encoding="utf-8")
    return p


def load(apex_dir: Path, name: str) -> dict | None:
    p = _sessions_dir(apex_dir) / f"{name}.json"
    if not p.exists():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def list_sessions(apex_dir: Path) -> list[str]:
    d = _sessions_dir(apex_dir)
    if not d.is_dir():
        return []
    return sorted(p.stem for p in d.glob("*.json"))


def _norm_identity(name: str) -> str:
    """Case/separator-insensitive identity key: lowercase, strip, drop [-_ .]."""
    s = str(name or "").strip().lower()
    for ch in "-_ .":
        s = s.replace(ch, "")
    return s


def canonical_identity(name: str, registered: list[str]):
    """Map a free-text identity label the hunt agent supplied to the ONE canonical
    registered session name it means, or None when it can't be resolved unambiguously
    (item 8). Resolution, in order: exact name; equal normalized form; a UNIQUE
    normalized suffix match (``userA`` -> ``eval-user-a``); a UNIQUE normalized
    substring match. Anything ambiguous or unmatched returns None — a cross-account
    test that quietly ran as the wrong (or no) identity would misattribute its result,
    so we never guess. ``""``/``none`` (explicit unauth) also return None; the caller
    owns the unauth path."""
    raw = str(name or "").strip()
    if not raw or raw.lower() == "none":
        return None
    reg = [r for r in (registered or []) if r]
    if raw in reg:
        return raw
    target = _norm_identity(raw)
    if not target:
        return None
    normed = [(r, _norm_identity(r)) for r in reg]
    exact = [r for r, n in normed if n == target]
    if len(exact) == 1:
        return exact[0]
    if len(target) >= 4:
        suffix = [r for r, n in normed if n.endswith(target) or target.endswith(n)]
        if len(suffix) == 1:
            return suffix[0]
        substr = [r for r, n in normed if target in n or n in target]
        if len(substr) == 1:
            return substr[0]
    return None


def cookie_header(ctx: dict) -> str:
    return "; ".join(f"{k}={v}" for k, v in (ctx.get("cookies") or {}).items() if k)


def header_args(ctx: dict) -> list[str]:
    out: list[str] = []
    ck = cookie_header(ctx)
    if ck:
        out.append(f"Cookie: {ck}")
    for k, v in (ctx.get("headers") or {}).items():
        if k and v:
            out.append(f"{k}: {v}")
    return out


def _host(target: str) -> str:
    t = target if "://" in target else "https://" + target
    return (urlparse(t).hostname or "").lower()


def auth_applies(ctx: dict, target: str) -> bool:
    apex = (ctx.get("origin_apex") or "").strip().lower()
    host = _host(target or "")
    if not apex or not host:
        return False
    return host == apex or host.endswith("." + apex)


# --- reusable session-token store (hunt token-economy #2, isolated half) -------
# A per-apex cache of login results keyed by (host, identity), so a later hunt
# reuses a token instead of re-authenticating from scratch (the 2026-10-17 run
# spent ~18% of its shells on re-login curls). Records are AuthContext-shaped
# (cookies/headers), so header_args()/the session-injection path consume them
# unchanged. Pure + file-backed; no network. The dispatch wiring that feeds a
# cached record into the hunt body is a separate change (owned by the #2 slot).
#
# Concurrency: hunts run as separate processes against one store file. Writes use
# an atomic os.replace so a reader never sees a half-written file; the read-modify-
# write is last-writer-wins, which for a token CACHE is harmless (worst case a hunt
# re-logs-in once). Never a source of truth — only an optimization.

def token_store_path(apex_dir: Path) -> Path:
    return Path(apex_dir) / "token_store.json"


def _token_key(host: str, identity: str) -> str:
    return f"{_host(host or '')}|{str(identity or '').strip().lower()}"


def load_tokens(apex_dir: Path) -> dict:
    """The whole store, or {} when absent/corrupt (never raises)."""
    p = token_store_path(apex_dir)
    if not p.exists():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_tokens(apex_dir: Path, store: dict) -> Path:
    p = token_store_path(apex_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(store, indent=2), encoding="utf-8")
    os.replace(tmp, p)   # atomic: a concurrent reader sees old-or-new, never partial
    return p


def token_is_fresh(record: dict, max_age_s: float, *, now: float | None = None) -> bool:
    """True iff `record` carries a `ts` within `max_age_s` of `now`. A record with
    no/garbage ts is NOT fresh (fail closed -> the caller re-authenticates)."""
    try:
        ts = float((record or {}).get("ts"))
    except (TypeError, ValueError):
        return False
    return (float(now if now is not None else time.time()) - ts) <= float(max_age_s)


def put_token(apex_dir: Path, host: str, identity: str, record: dict,
              *, now: float | None = None) -> Path:
    """Cache `record` (an AuthContext-shaped dict: cookies/headers) for
    (host, identity), stamping a `ts` for staleness checks. Returns the store path."""
    store = load_tokens(apex_dir)
    rec = dict(record or {})
    rec["ts"] = float(now if now is not None else time.time())
    store[_token_key(host, identity)] = rec
    return _write_tokens(apex_dir, store)


def get_token(apex_dir: Path, host: str, identity: str,
              *, max_age_s: float | None = None, now: float | None = None) -> dict | None:
    """The cached record for (host, identity), or None if absent — or, when
    `max_age_s` is given, if the record is older than that (a staleness canary the
    caller can lean on instead of a live probe)."""
    rec = load_tokens(apex_dir).get(_token_key(host, identity))
    if rec is None:
        return None
    if max_age_s is not None and not token_is_fresh(rec, max_age_s, now=now):
        return None
    return rec


def invalidate_token(apex_dir: Path, host: str, identity: str) -> None:
    """Drop a cached record (e.g. after a live 401 proves it dead). No-op if absent."""
    store = load_tokens(apex_dir)
    if store.pop(_token_key(host, identity), None) is not None:
        _write_tokens(apex_dir, store)


# A real session secret (session id, cf_clearance, Bearer JWT) is long; tiny
# cookie values like localeDomain=en or a "1" flag are not secrets. Redacting
# them is both pointless and destructive: a naive substring replace of "en"/"1"
# rewrites structural JSON tokens ("parent", "Agent", every digit) and corrupts
# the event line it is scrubbing. Only redact values long enough to be a credential.
_SCRUB_MIN_LEN = 8


def scrub(text: str, ctx: dict | None) -> str:
    if not text or not ctx:
        return text
    vals = list((ctx.get("cookies") or {}).values()) + list((ctx.get("headers") or {}).values())
    out = text
    for v in vals:
        if v and len(str(v)) >= _SCRUB_MIN_LEN:
            out = out.replace(str(v), "<redacted>")
    return out


# --- session doctor: liveness / staleness (SP1 §2.1) ---------------------------

import argparse
import sys
import urllib.request

from amaterasu.agent.config import TARGETS_DIR

_LOGIN_MARKERS = ("login", "sign in", "log in", "authenticate")
# Matched on WORD BOUNDARIES, never as a bare substring. An authenticated API
# response routinely carries the login word inside a longer identifier --
# `lastLoginIp`, `loginCount`, `last_login_at`, `"logins"` -- and those fields
# exist ONLY when the request was authenticated. Substring-matching them inverted
# the probe: the very field that proves a session is live declared it dead, so
# `auth_hunt` logged `{"registered": 2, "live": 0}` and the whole authenticated
# surface went untested on every eval run. `\b` is exactly the right test here:
# in `lastloginip` the "login" is flanked by word characters so it does not
# match, while a logged-out SPA's `<button>Login</button>` or `href="/login"` is
# flanked by non-word characters and still does.
_LOGIN_MARKER_RE = re.compile(
    "|".join(r"\b" + re.escape(m) + r"\b" for m in _LOGIN_MARKERS))


def probe_url(ctx: dict) -> str:
    u = (ctx.get("probe_url") or "").strip()
    if u:
        return u
    return "https://" + (ctx.get("origin_apex") or "").strip().lower() + "/"


def _looks_logged_out(body: str) -> bool:
    return bool(_LOGIN_MARKER_RE.search((body or "").lower()))


def session_probe(ctx: dict, runner_fn) -> bool:
    """True iff the session still reads as logged in. runner_fn(url, header_args)
    -> (status, body). Any error => not live (fail closed).

    A ctx may name a `live_marker`: a substring that appears in the probe response
    only when the request was authenticated (an identity field of an API response,
    say). When present it is the sole test. Without one we fall back to "200 and no
    login word in the body" — a heuristic that is wrong for any SPA, whose shell
    ships the word "login" in its markup regardless of auth state, so a live session
    reads as STALE and the authenticated phases silently no-op."""
    try:
        status, body = runner_fn(probe_url(ctx), header_args(ctx))
    except Exception:
        return False
    if status != 200:
        return False
    marker = (ctx.get("live_marker") or "").strip()
    if marker:
        return marker in (body or "")
    return not _looks_logged_out(body)


# The doctor probes a live target from the operator's machine, which runs no VPN,
# so the probe goes out through the egress proxy the rest of the pipeline uses.
EGRESS_PROXY = "http://127.0.0.1:8888"
# A bare urllib User-Agent is refused outright by a bot-managed edge, which the
# doctor would misread as a dead session. Present as a browser, as the rest of the
# probe path does; anything the caller passes explicitly still wins.
_BROWSER_HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36",
    "Accept": "application/json, text/html;q=0.9, */*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}
# Enough of the response to reach an identity field; an API config document buries
# the user object well past the first few KB.
_PROBE_READ_BYTES = 262144


def _default_runner(proxy: str = EGRESS_PROXY):
    """A real HTTP runner for the CLI, routed through the egress proxy so the
    probe never leaves via the host's real IP. Kept injectable for tests."""
    def run(url: str, headers: list[str]):
        req = urllib.request.Request(url)
        supplied = {h.partition(": ")[0].lower() for h in headers}
        for k, v in _BROWSER_HEADERS.items():
            if k.lower() not in supplied:
                req.add_header(k, v)
        for h in headers:
            k, _, v = h.partition(": ")
            req.add_header(k, v)
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
        with opener.open(req, timeout=20) as resp:  # noqa: S310
            return resp.getcode(), resp.read(_PROBE_READ_BYTES).decode("utf-8", "replace")
    return run


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m amaterasu.agent.session")
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("doctor", help="report LIVE/STALE for each saved session")
    d.add_argument("apex")
    args = ap.parse_args(argv)
    if args.cmd == "doctor":
        apex_dir = Path(TARGETS_DIR) / args.apex
        names = list_sessions(apex_dir)
        if not names:
            print(f"no sessions under targets/{args.apex}/sessions/")
            return 0
        runner = _default_runner()
        for name in names:
            ctx = load(apex_dir, name)
            state = "LIVE" if session_probe(ctx, runner) else "STALE"
            print(f"{name}: {state}")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
