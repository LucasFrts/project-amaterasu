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


def scrub(text: str, ctx: dict | None) -> str:
    if not text or not ctx:
        return text
    vals = list((ctx.get("cookies") or {}).values()) + list((ctx.get("headers") or {}).values())
    out = text
    for v in vals:
        if v:
            out = out.replace(str(v), "<redacted>")
    return out
