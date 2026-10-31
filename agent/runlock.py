"""Per-apex orchestrator pidfile (`targets/<apex>/orchestrator.pid`). Written at
session_start and cleared at session_end so the TUI launcher can tell whether a
run is already going. Liveness is re-checked with signal 0, so a stale file left
by a crashed run reads as not running."""
from __future__ import annotations

import json
import os
from pathlib import Path

from amaterasu.agent.fs_safe import exists_safe


def path(apex_dir: Path) -> Path:
    return Path(apex_dir) / "orchestrator.pid"


def write(apex_dir: Path, pid: int | None = None) -> Path:
    p = path(apex_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"pid": pid if pid is not None else os.getpid()}),
                 encoding="utf-8")
    return p


def read(apex_dir: Path) -> int | None:
    p = path(apex_dir)
    if not exists_safe(p):
        return None
    try:
        pid = json.loads(p.read_text(encoding="utf-8")).get("pid")
    except (json.JSONDecodeError, OSError, AttributeError):
        return None
    return pid if isinstance(pid, int) else None


def _default_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True   # exists, owned by someone else
    except OSError:
        return False
    return True


def is_running(apex_dir: Path, *, alive_fn=None) -> bool:
    pid = read(apex_dir)
    if pid is None:
        return False
    return (alive_fn or _default_alive)(pid)


def clear(apex_dir: Path) -> None:
    try:
        path(apex_dir).unlink()
    except FileNotFoundError:
        pass
