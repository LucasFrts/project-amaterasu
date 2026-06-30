"""Async steering queue: directives.jsonl — the only write path from the
dashboard back into the agent. Append-only; the orchestrator drains pending
records at phase boundaries (scope-gated, fail-closed)."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

_FIELDS = ("seed_host", "vuln_class", "hint", "source_node")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _path(apex_dir: Path) -> Path:
    return Path(apex_dir) / "directives.jsonl"


def _read(apex_dir: Path) -> list[dict]:
    p = _path(apex_dir)
    if not p.exists():
        return []
    out = []
    for l in p.read_text(encoding="utf-8").splitlines():
        if l.strip():
            try:
                out.append(json.loads(l))
            except json.JSONDecodeError:
                continue
    return out


def append_directive(apex_dir: Path, body: dict) -> dict:
    apex_dir = Path(apex_dir)
    apex_dir.mkdir(parents=True, exist_ok=True)
    existing = _read(apex_dir)
    rec = {"id": f"d{len(existing)}", "ts": _now(), "status": "pending"}
    for k in _FIELDS:
        rec[k] = body.get(k)
    if not rec["seed_host"]:
        raise ValueError("seed_host is required")
    with _path(apex_dir).open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")
    return rec


def pending(apex_dir: Path) -> list[dict]:
    return [d for d in _read(apex_dir) if d.get("status") == "pending"]


def mark_consumed(apex_dir: Path, directive_id: str) -> None:
    apex_dir = Path(apex_dir)
    recs = _read(apex_dir)
    for r in recs:
        if r.get("id") == directive_id:
            r["status"] = "consumed"
    _path(apex_dir).write_text(
        "\n".join(json.dumps(r) for r in recs) + ("\n" if recs else ""), encoding="utf-8")
