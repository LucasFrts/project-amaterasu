"""The SP4 co-pilot control lock (Slice 2). A small mutable state file the dashboard
toggles and the drive loop reads before EVERY action. Fail-safe: absent/unknown ⇒
the operator holds control, so the agent never drives unless explicitly granted."""
from __future__ import annotations

import json
from pathlib import Path

_HOLDERS = ("operator", "agent")


def _path(apex_dir) -> Path:
    return Path(apex_dir) / "copilot-control.json"


def read_control(apex_dir) -> dict:
    p = _path(apex_dir)
    if not p.exists():
        return {"holder": "operator", "ts": ""}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {"holder": "operator", "ts": ""}
    if not isinstance(data, dict):
        return {"holder": "operator", "ts": ""}
    holder = data.get("holder")
    if holder not in _HOLDERS:                 # unknown -> fail-safe to operator
        return {"holder": "operator", "ts": data.get("ts", "")}
    return {"holder": holder, "ts": data.get("ts", "")}


def set_holder(apex_dir, holder, *, now_fn=None) -> dict:
    if holder not in _HOLDERS:
        raise ValueError(f"holder must be one of {_HOLDERS}, got {holder!r}")
    ts = (now_fn or _now)()
    rec = {"holder": holder, "ts": ts}
    p = _path(apex_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(rec), encoding="utf-8")
    return rec


def agent_holds(apex_dir) -> bool:
    return read_control(apex_dir)["holder"] == "agent"


def operator_paused(apex_dir) -> bool:
    """True IFF the control file EXISTS and holder == 'operator'. Unlike
    read_control's fail-safe (operator-holds-by-default when the file is
    absent), a missing file here means NOT paused -- a headless run with no
    control file must never be considered paused."""
    p = _path(apex_dir)
    if not p.exists():
        return False
    return read_control(apex_dir)["holder"] == "operator"


def pause_wait(apex_dir, *, sleep_fn, emit_fn=None, poll_s=1.0, is_paused_fn=None) -> None:
    """Block at a phase boundary while the operator holds pause. Headless-safe:
    with no control file, is_paused_fn() is False on the first check and this
    returns immediately with no sleep and no emit."""
    check = is_paused_fn or (lambda: operator_paused(apex_dir))
    blocked = False
    while check():
        if not blocked:
            blocked = True
            if emit_fn is not None:
                emit_fn("paused")
        sleep_fn(poll_s)
    if blocked and emit_fn is not None:
        emit_fn("resumed")


def _now() -> str:  # pragma: no cover - trivial wall-clock
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
