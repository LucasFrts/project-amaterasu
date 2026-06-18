"""Pure functions reading state.json + events.jsonl. No database, no caching —
files are the source of truth, read fresh on every call."""
from __future__ import annotations

import json
from pathlib import Path

from amaterasu.agent.telemetry import compute_health


def _read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _host_state(apex_dir: Path, host: str) -> dict:
    p = apex_dir / host / "state.json"
    return _read_json(p) if p.exists() else {}


def list_targets(targets_dir: Path) -> list[dict]:
    rows = []
    for state_file in sorted(targets_dir.glob("*/state.json")):
        apex_dir = state_file.parent
        state = _read_json(state_file)
        subs = state.get("subdomains", [])
        core_hosts = [s["host"] for s in subs if s.get("tier", "core") == "core"]
        fingerprinted = [h for h in core_hosts
                         if _host_state(apex_dir, h).get("fingerprint")]
        rows.append({
            "name": state.get("name", apex_dir.name),
            "phase": state.get("phase", "init"),
            "status": compute_health(apex_dir / "events.jsonl"),
            "last_run": state_file.stat().st_mtime,
            "confirmed_count": len(state.get("confirmed", [])),
            "core_hosts_total": len(core_hosts),
            "core_hosts_fingerprinted": len(fingerprinted),
        })
    return rows


def get_target(targets_dir: Path, apex: str) -> dict | None:
    apex_dir = targets_dir / apex
    state_file = apex_dir / "state.json"
    if not state_file.exists():
        return None
    state = _read_json(state_file)
    state["status"] = compute_health(apex_dir / "events.jsonl")
    return state


def get_events(targets_dir: Path, apex: str, *, since: str | None = None,
               type: str | None = None) -> list[dict]:
    events_file = targets_dir / apex / "events.jsonl"
    if not events_file.exists():
        return []
    records = [json.loads(l) for l in events_file.read_text(encoding="utf-8").splitlines()
               if l.strip()]
    if since:
        records = [r for r in records if r["ts"] > since]
    if type:
        records = [r for r in records if r["type"] == type]
    return list(reversed(records))
