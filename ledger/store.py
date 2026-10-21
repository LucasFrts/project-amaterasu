"""Findings ledger core: Record model + load/save/add/update/query.

Pure code, no network, no LLM. Every finding that reaches `confirmed` in an
apex's `state.json` can be tracked here through to a terminal status. The
ledger is never the sole record of a finding — it indexes `finding_path`
pointing at the real file under `targets/<apex>/findings/`; it never writes
or deletes that file.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from amaterasu.agent import vuln_catalog

STATUSES = ("candidate", "confirmed", "submitted", "paid", "rejected", "withdrawn")


def add_record(
    records: list[dict],
    *,
    id: str,
    program: str,
    apex: str,
    vuln_class_raw: str,
    finding_path: str,
    status: str = "confirmed",
    severity: str | None = None,
    note: str | None = None,
    now: datetime | None = None,
    elog=None,
    caller: str = "ledger",
) -> dict:
    """Append a new record to `records` (in place) and return it.

    Raises ValueError if `id` already exists in `records`."""
    if any(r["id"] == id for r in records):
        raise ValueError(f"duplicate id: {id}")
    now = now or datetime.now(timezone.utc)
    vuln_class = vuln_catalog.normalize_vuln_class(
        vuln_class_raw, elog=elog, caller=caller
    )
    record = {
        "id": id,
        "program": program,
        "apex": apex,
        "vuln_class": vuln_class,
        "vuln_class_raw": vuln_class_raw,
        "finding_path": finding_path,
        "severity": severity,
        "status": status,
        "history": [
            {"status": status, "at": now.isoformat(), "note": note},
        ],
    }
    records.append(record)
    return record


def update_status(
    records: list[dict],
    id: str,
    status: str,
    *,
    note: str | None = None,
    now: datetime | None = None,
) -> dict:
    """Mutate the record matching `id`: set its status and append a history
    entry. Raises KeyError if no record matches `id`, ValueError if `status`
    is not a recognized status."""
    record = next((r for r in records if r["id"] == id), None)
    if record is None:
        raise KeyError(id)
    if status not in STATUSES:
        raise ValueError(status)
    now = now or datetime.now(timezone.utc)
    record["status"] = status
    record["history"].append({"status": status, "at": now.isoformat(), "note": note})
    return record


def stale_records(
    records: list[dict], *, days: int, now: datetime | None = None
) -> list[dict]:
    """Records whose current status is "confirmed" and whose last history
    entry is at least `days` old."""
    now = now or datetime.now(timezone.utc)
    threshold = timedelta(days=days)
    out = []
    for r in records:
        if r["status"] != "confirmed":
            continue
        last_at = datetime.fromisoformat(r["history"][-1]["at"])
        if now - last_at >= threshold:
            out.append(r)
    return out


def rejections_for(records: list[dict], *, program: str, vuln_class: str) -> list[dict]:
    """Records matching `program` and `vuln_class` whose current status is
    "rejected"."""
    return [
        r
        for r in records
        if r["program"] == program
        and r["vuln_class"] == vuln_class
        and r["status"] == "rejected"
    ]


def load_ledger(path: Path) -> list[dict]:
    """Load the ledger file at `path`. Returns [] if it doesn't exist."""
    path = Path(path)
    if not path.exists():
        return []
    return json.loads(path.read_text())


def save_ledger(path: Path, records: list[dict]) -> None:
    """Atomically write `records` to `path`, creating parent dirs if needed."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(records, indent=2))
    os.replace(tmp_path, path)
