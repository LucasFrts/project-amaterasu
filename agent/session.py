"""AuthContext: a per-apex authenticated session (cookies + headers) captured
once and injected into every in-scope outbound request. Pure + file-backed; no
network. Secrets are scrubbed from telemetry via scrub()."""
from __future__ import annotations

import json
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


def probe_url(ctx: dict) -> str:
    u = (ctx.get("probe_url") or "").strip()
    if u:
        return u
    return "https://" + (ctx.get("origin_apex") or "").strip().lower() + "/"


def _looks_logged_out(body: str) -> bool:
    low = (body or "").lower()
    return any(m in low for m in _LOGIN_MARKERS)


def session_probe(ctx: dict, runner_fn) -> bool:
    """True iff the session still reads as logged in: the probe URL returns 200
    and the body shows no login marker. runner_fn(url, header_args) -> (status, body).
    Any error => not live (fail closed)."""
    try:
        status, body = runner_fn(probe_url(ctx), header_args(ctx))
    except Exception:
        return False
    return status == 200 and not _looks_logged_out(body)


def _default_runner():
    """A real HTTP runner for the CLI. NOTE: this fetches from the host network;
    route through the egress proxy in a later slice. Kept injectable for tests."""
    def run(url: str, headers: list[str]):
        req = urllib.request.Request(url)
        for h in headers:
            k, _, v = h.partition(": ")
            req.add_header(k, v)
        with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310
            return resp.getcode(), resp.read(4096).decode("utf-8", "replace")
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
