"""Per-apex login config: `targets/<apex>/login.json`. Non-secret only (selectors,
URLs, a credential label) -- credentials stay in credentials.json. Absent file
means login pre-fill and the session auto-refresh simply do not run."""
from __future__ import annotations

import json
from pathlib import Path

_KEYS = ("login_url", "user_selector", "pass_selector", "submit_selector",
         "credential_label", "live_marker", "probe_url", "opener_selector")


def path(apex_dir: Path) -> Path:
    return Path(apex_dir) / "login.json"


def load(apex_dir: Path) -> dict | None:
    p = path(apex_dir)
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None
    if not isinstance(data, dict):
        return None
    return normalize(data)


def save(apex_dir: Path, data: dict) -> Path:
    d = Path(apex_dir)
    d.mkdir(parents=True, exist_ok=True)
    p = path(d)
    p.write_text(json.dumps(normalize(data), indent=2), encoding="utf-8")
    return p


def normalize(data: dict) -> dict:
    data = data or {}
    return {k: str(data.get(k) or "") for k in _KEYS}
