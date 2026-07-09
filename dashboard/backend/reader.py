"""Pure functions reading state.json + events.jsonl. No database, no caching —
files are the source of truth, read fresh on every call."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from amaterasu.agent import graph as graph_mod
from amaterasu.agent.blackboard import Apex
from amaterasu.agent.orchestrator import compute_status
from amaterasu.agent.telemetry import compute_health, parse_events, host_health, host_phase
from amaterasu.agent.consult_shadow import parse_consults_records


# A host is "hunted" once its latest phase reaches the hunt loop (the analyst
# sub-step runs only inside it) or beyond.
_HUNTED_PHASES = {"analyst", "hunt", "validate", "report"}


def _read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _host_state(apex_dir: Path, host: str) -> dict:
    p = apex_dir / host / "state.json"
    return _read_json(p) if p.exists() else {}


def list_targets(targets_dir: Path) -> list[dict]:
    rows = []
    for state_file in sorted(targets_dir.glob("*/state.json")):
        apex_dir = state_file.parent
        try:
            state = _read_json(state_file)
        except json.JSONDecodeError:
            # Skip malformed state.json files gracefully
            continue
        subs = state.get("subdomains", [])
        core_hosts = [s["host"] for s in subs if s.get("tier", "core") == "core"]
        fingerprinted = [h for h in core_hosts
                         if _host_state(apex_dir, h).get("fingerprint")]
        # Convert st_mtime (epoch float) to ISO 8601 UTC string
        last_run_iso = datetime.fromtimestamp(
            state_file.stat().st_mtime, tz=timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        rows.append({
            "name": state.get("name", apex_dir.name),
            "phase": state.get("phase", "init"),
            "status": compute_health(apex_dir / "events.jsonl"),
            "last_run": last_run_iso,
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
    try:
        state = _read_json(state_file)
    except json.JSONDecodeError:
        # Return None for malformed state.json (same as not-found case)
        return None
    state["status"] = compute_health(apex_dir / "events.jsonl")
    records = parse_events(apex_dir / "events.jsonl")
    for entry in state.get("subdomains", []):
        host_st = _host_state(apex_dir, entry["host"])
        entry["phase"] = host_phase(records, entry["host"])
        entry["status"] = host_health(records, entry["host"])
        entry["candidates"] = host_st.get("candidates", [])
        entry["confirmed"] = host_st.get("confirmed", [])
    # Run coverage for the header: how many core hosts actually reached hunt+, and
    # how many ranked leads the budget never got to (from the honest session_end).
    core = [s for s in state.get("subdomains", []) if s.get("tier", "core") == "core"]
    hunted = sum(1 for s in core if s.get("phase") in _HUNTED_PHASES)
    state["core_total"] = len(core)
    state["hunted"] = hunted
    sess = [r for r in records if r.get("type") == "session_end"]
    unhunted = (sess[-1].get("detail") or {}).get("unhunted") if sess else None
    state["unhunted"] = unhunted if unhunted is not None else max(0, len(core) - hunted)
    state.update(compute_status(Apex(apex_dir)))
    return state


def get_graph(targets_dir: Path, apex: str) -> dict | None:
    apex_dir = targets_dir / apex
    if not (apex_dir / "state.json").exists():
        return None
    records = parse_events(apex_dir / "events.jsonl")
    return graph_mod.build_graph(records, apex=apex)


def parse_consults(targets_dir: Path, apex: str) -> list[dict]:
    """Merged consult pairs (DeepSeek vs Fable) for the Consults panel. Empty
    when the run had no shadow enabled (no consults.jsonl)."""
    path = targets_dir / apex / "consults.jsonl"
    if not path.exists():
        return []
    records = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return parse_consults_records(records)


def parse_copilot(targets_dir: Path, apex: str) -> dict:
    """The SP4 co-pilot snapshot (surface + advisory cards). Empty dict shape when
    the co-pilot hasn't written one yet."""
    path = targets_dir / apex / "copilot.json"
    if not path.exists():
        return {"surface": [], "cards": []}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {"surface": [], "cards": []}


def read_copilot_control(targets_dir: Path, apex: str) -> dict:
    """The SP4 co-pilot control-lock state for the dashboard driver banner."""
    from amaterasu.agent import copilot_control as ctl
    return ctl.read_control(Path(targets_dir) / apex)


def get_events(targets_dir: Path, apex: str, *, since: str | None = None,
               type: str | None = None) -> list[dict]:
    events_file = targets_dir / apex / "events.jsonl"
    if not events_file.exists():
        return []
    records = []
    for l in events_file.read_text(encoding="utf-8").splitlines():
        if not l.strip():
            continue
        try:
            records.append(json.loads(l))
        except json.JSONDecodeError:
            # Skip malformed lines gracefully (e.g., mid-write during active hunt)
            continue
    if since:
        records = [r for r in records if r["ts"] > since]
    if type:
        records = [r for r in records if r["type"] == type]
    return list(reversed(records))
