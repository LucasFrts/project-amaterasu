"""Local usage tracker for the Lightpanda Cloud free-tier browser-hour pool.

Lightpanda Cloud enforces the real limit server-side (the free plan simply
stops granting sessions once the monthly pool is spent — see
docs/run-on-lightpanda-cloud/limits-and-billing). This tracker is a
conservative LOCAL estimate on top of that: it lets get_browser_backend()
(browser_backend.py) proactively fall back to the chrome-devtools-mcp backend
BEFORE paying for a connection Lightpanda would refuse anyway, and surfaces
one warning near the ceiling instead of finding out mid-run. State is a small
JSON file (not a database — this budget is tiny and single-host), reset on
calendar-month rollover.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from amaterasu.agent.config import (
    LIGHTPANDA_STATE_FILE, LIGHTPANDA_WARN_PCT, lightpanda_free_hours,
)


def _month_key(ts: float | None = None) -> str:
    import datetime
    dt = datetime.datetime.fromtimestamp(ts if ts is not None else time.time())
    return f"{dt.year:04d}-{dt.month:02d}"


def _load(path: Path) -> dict:
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        data = {}
    if data.get("month") != _month_key():
        data = {"month": _month_key(), "seconds_used": 0.0}
    return data


def _save(data: dict, path: Path) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data))
    except OSError as exc:
        print(f"lightpanda_quota: persist failed ({exc!r}) — usage not saved")


def free_seconds_cap() -> float:
    return lightpanda_free_hours() * 3600.0


def used_seconds(path: Path = LIGHTPANDA_STATE_FILE) -> float:
    return float(_load(path).get("seconds_used", 0.0))


def remaining_seconds(path: Path = LIGHTPANDA_STATE_FILE) -> float:
    return max(0.0, free_seconds_cap() - used_seconds(path))


def exhausted(path: Path = LIGHTPANDA_STATE_FILE) -> bool:
    return remaining_seconds(path) <= 0.0


def record_seconds(seconds: float, path: Path = LIGHTPANDA_STATE_FILE) -> dict:
    """Add `seconds` of Lightpanda session time to this month's usage and
    persist. Prints (at most) one warning when usage crosses the warn
    threshold, and one when it crosses the hard cap — callers decide what to
    DO about the cap (get_browser_backend() switches backends); this module
    only tracks and reports."""
    if seconds <= 0:
        return _load(path)
    data = _load(path)
    before = data.get("seconds_used", 0.0)
    after = before + seconds
    data["seconds_used"] = after
    _save(data, path)
    cap = free_seconds_cap()
    if after >= cap > before:
        print(f"lightpanda: cota free esgotada este mes ({cap/3600:.1f}h) "
              "— caindo pro Chrome MCP (chrome-devtools-mcp) ate o reset mensal.")
    elif after >= cap * LIGHTPANDA_WARN_PCT > before:
        left_min = max(0.0, (cap - after) / 60.0)
        print(f"lightpanda: aviso — restam ~{left_min:.0f}min de cota free este mes "
              f"({LIGHTPANDA_WARN_PCT:.0%} usado).")
    return data
