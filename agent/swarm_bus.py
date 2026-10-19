"""Swarm discovery bus — append-only, same-host, multi-process safe.

A sibling JSONL file (`swarm-bus.jsonl`) in the apex dir carries small
structured records (discovery / claim / release / message / finding) that
multiple orchestrator processes (terminals) on ONE machine append to while
working the same target. Each record is written in a single `O_APPEND`
`os.write()` and kept under PIPE_BUF so concurrent appends never interleave
on a local filesystem. Readers skip partial/corrupt trailing lines.

Local filesystem only — never NFS/SMB, where append is simulated and racy.
Deterministic, stdlib-only, no LLM. See
docs/superpowers/specs/2026-10-18-agentic-swarm-evolution-design.md §6/§11b.
"""
from __future__ import annotations

import json
import os
import secrets
import socket
import time
from pathlib import Path

BUS_FILE = "swarm-bus.jsonl"
MAX_RECORD_BYTES = 4000  # < PIPE_BUF (4096) so a single write() is atomic

_BOOT_NONCE = secrets.token_hex(3)


def owner_id() -> str:
    """Stable id for this process: host-pid-bootnonce."""
    return f"{socket.gethostname()}-{os.getpid()}-{_BOOT_NONCE}"


def _bus_path(apex_dir) -> Path:
    return Path(apex_dir) / BUS_FILE


def _serialize(record: dict) -> bytes:
    line = json.dumps(record, ensure_ascii=False) + "\n"
    if len(line.encode("utf-8")) >= MAX_RECORD_BYTES:
        # Elide the payload to keep the record atomic (single sub-PIPE_BUF write).
        record = dict(record)
        record["detail"] = {"elided": True, "keys": sorted(str(k) for k in record.get("detail", {}))}
        line = json.dumps(record, ensure_ascii=False) + "\n"
    return line.encode("utf-8")


def emit(apex_dir, kind: str, detail: dict, *, owner: str | None = None) -> dict:
    """Append one record to the bus; return the record as written."""
    record = {
        "id": secrets.token_hex(6),
        "ts": time.time(),
        "owner": owner or owner_id(),
        "kind": kind,
        "detail": detail,
    }
    payload = _serialize(record)
    # Reflect elision back into the returned record so callers see what was stored.
    stored = json.loads(payload.decode("utf-8"))
    path = _bus_path(apex_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    try:
        os.write(fd, payload)
    finally:
        os.close(fd)
    return stored


def read(apex_dir, kinds: set[str] | None = None, *, since_ts: float = 0.0) -> list[dict]:
    """Read bus records in file order, skipping unparseable (partial) lines."""
    path = _bus_path(apex_dir)
    if not path.exists():
        return []
    out: list[dict] = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue  # partial/corrupt line mid-append — skip
            if not isinstance(rec, dict):
                continue
            if kinds is not None and rec.get("kind") not in kinds:
                continue
            if rec.get("ts", 0.0) <= since_ts:
                continue
            out.append(rec)
    return out


def drain_messages(apex_dir, allows, *, since_ts: float = 0.0):
    """Partition `message` records into (accepted, rejected) by scope.

    Fail-closed: a message is accepted only if it carries a `seed_host` AND
    `allows(seed_host)` is truthy. Missing host or denied host → rejected.
    Pure function; the caller applies accepted messages.
    """
    accepted: list[dict] = []
    rejected: list[dict] = []
    for rec in read(apex_dir, kinds={"message"}, since_ts=since_ts):
        host = (rec.get("detail") or {}).get("seed_host")
        if host and allows(host):
            accepted.append(rec)
        else:
            rejected.append(rec)
    return accepted, rejected
