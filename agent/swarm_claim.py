"""Decentralized claim/lease over shared worklist items — same-host, boss-free.

An operator/terminal atomically claims a unit of work by creating a lease file
via `os.link()` (atomic on a local filesystem, fails if the link already
exists — this reveals the single race winner). A lease carries a TTL and a
monotonic fencing token; a holder re-checks `verify()` before committing a
finding so a zombie whose lease expired and was reclaimed cannot write. A
`reap_expired()` sweep clears orphaned leases.

Local filesystem only (never NFS/SMB). Deterministic, stdlib-only, no LLM.
See docs/superpowers/specs/2026-10-18-agentic-swarm-evolution-design.md §6/§11b.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from dataclasses import dataclass
from pathlib import Path

CLAIMS_DIR = "claims"


@dataclass
class Claim:
    key: str
    owner: str
    token: int
    expires_at: float


def _claims_dir(apex_dir) -> Path:
    d = Path(apex_dir) / CLAIMS_DIR
    d.mkdir(parents=True, exist_ok=True)
    return d


def _lease_path(apex_dir, key: str) -> Path:
    safe = hashlib.sha1(key.encode("utf-8")).hexdigest()[:16]
    return _claims_dir(apex_dir) / f"{safe}.lease"


def _read_lease(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _now(now: float | None) -> float:
    return time.time() if now is None else now


def _write_lease_atomic(path: Path, data: dict) -> bool:
    """Create `path` atomically iff it does not exist. Return True on success."""
    tmp = path.parent / f".tmp-{secrets.token_hex(8)}"
    tmp.write_text(json.dumps(data), encoding="utf-8")
    try:
        os.link(str(tmp), str(path))  # atomic; FileExistsError if held
        return True
    except FileExistsError:
        return False
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass


def claim(apex_dir, key: str, *, owner: str | None = None, ttl: float = 300.0,
          now: float | None = None) -> Claim | None:
    """Claim `key`, or return None if a live lease is held by another owner."""
    from amaterasu.agent import swarm_bus  # lazy, avoid import cycle

    owner = owner or swarm_bus.owner_id()
    t = _now(now)
    path = _lease_path(apex_dir, key)

    for _attempt in (1, 2):
        existing = _read_lease(path)
        prev_token = 0
        if existing is not None:
            if existing.get("expires_at", 0.0) > t:
                return None  # live lease held by someone
            prev_token = int(existing.get("token", 0))
            # expired → reap, then retry the atomic create
            try:
                path.unlink()
            except OSError:
                pass
        token = prev_token + 1
        data = {"owner": owner, "token": token, "expires_at": t + ttl, "key": key}
        if _write_lease_atomic(path, data):
            return Claim(key=key, owner=owner, token=token, expires_at=t + ttl)
        # lost the race to another creator — loop re-reads and may yield None
    return None


def renew(apex_dir, claim_obj: Claim, *, ttl: float = 300.0,
          now: float | None = None) -> Claim | None:
    t = _now(now)
    path = _lease_path(apex_dir, claim_obj.key)
    cur = _read_lease(path)
    if cur is None or cur.get("owner") != claim_obj.owner or int(cur.get("token", -1)) != claim_obj.token:
        return None
    data = {"owner": claim_obj.owner, "token": claim_obj.token, "expires_at": t + ttl, "key": claim_obj.key}
    tmp = path.parent / f".tmp-{secrets.token_hex(8)}"
    tmp.write_text(json.dumps(data), encoding="utf-8")
    os.replace(str(tmp), str(path))  # atomic overwrite by current owner
    return Claim(key=claim_obj.key, owner=claim_obj.owner, token=claim_obj.token, expires_at=t + ttl)


def release(apex_dir, claim_obj: Claim) -> None:
    path = _lease_path(apex_dir, claim_obj.key)
    cur = _read_lease(path)
    if cur is not None and cur.get("owner") == claim_obj.owner and int(cur.get("token", -1)) == claim_obj.token:
        try:
            path.unlink()
        except OSError:
            pass


def verify(apex_dir, claim_obj: Claim, *, now: float | None = None) -> bool:
    """Pre-commit fencing check: on-disk lease still matches owner+token+live."""
    t = _now(now)
    cur = _read_lease(_lease_path(apex_dir, claim_obj.key))
    return (
        cur is not None
        and cur.get("owner") == claim_obj.owner
        and int(cur.get("token", -1)) == claim_obj.token
        and cur.get("expires_at", 0.0) > t
    )


def is_live(apex_dir, key: str, *, now: float | None = None) -> bool:
    t = _now(now)
    cur = _read_lease(_lease_path(apex_dir, key))
    return cur is not None and cur.get("expires_at", 0.0) > t


def reap_expired(apex_dir, *, now: float | None = None) -> int:
    t = _now(now)
    d = _claims_dir(apex_dir)
    n = 0
    for path in d.glob("*.lease"):
        cur = _read_lease(path)
        if cur is None or cur.get("expires_at", 0.0) <= t:
            try:
                path.unlink()
                n += 1
            except OSError:
                pass
    return n
