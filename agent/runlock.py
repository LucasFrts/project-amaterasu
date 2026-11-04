"""Per-apex orchestrator pidfile (`targets/<apex>/orchestrator.pid`). Written at
session_start and cleared at session_end so the TUI launcher can tell whether a
run is already going. Liveness is re-checked with signal 0, so a stale file left
by a crashed run reads as not running.

F13 (Stage 5 correction round, pentester property 5 / "the runlock
pid-liveness residual"): two defects used to live here.

(1) `write` was an unconditional `Path.write_text` -- not an atomic create --
so the orchestrator's own check-then-write (`is_running()` then, much later,
`write()`) had a real race window: two orchestrators started inside that
window both read "not running" and both wrote, the second clobbering the
first's pid, and the loser's later `clear()` then deleting the SURVIVOR's
lock. `acquire()` below collapses check-and-write into one atomic
`os.open(..., O_CREAT | O_EXCL)` call -- the orchestrator now calls it
directly instead of `is_running()` + `write()`, so there is no window.

(2) `is_running()` told a live pid from a dead one by signal 0 alone, which
cannot tell "my orchestrator is still running" from "an unrelated process
was later started and happened to inherit this exact pid" (pid reuse is
routine on a long-lived host). `write` now also records the pid's
`/proc/<pid>/stat` start-time tick count (`_proc_start_ticks`) alongside the
pid; `is_running` re-reads that same pid's CURRENT start time and, when both
are available, requires them to match. When a start time cannot be
determined (non-Linux, or the `/proc` entry is already gone) this degrades
to the old signal-0-only behavior -- never a new false refusal."""
from __future__ import annotations

import json
import os
from pathlib import Path

from amaterasu.agent.fs_safe import exists_safe


def path(apex_dir: Path) -> Path:
    return Path(apex_dir) / "orchestrator.pid"


def _proc_start_ticks(pid: int) -> int | None:
    """The process's start time, in clock ticks since boot (`/proc/<pid>/stat`
    field 22) -- stable for the lifetime of a given pid, so a LATER process
    that happens to inherit the same pid gets a different value. Returns
    `None` when the field can't be determined (no `/proc` -- non-Linux --, the
    process is already gone, or the line is malformed), which callers must
    treat as "identity unknown", not "identity mismatch"."""
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8") as f:
            data = f.read()
    except OSError:
        return None
    try:
        # `comm` (field 2) is parenthesized and may itself contain ')' or
        # whitespace -- splitting on the LAST ')' is the standard-safe way
        # to skip past it to field 3 onward.
        after = data.rsplit(")", 1)[1].split()
        return int(after[19])  # field 22 overall == after[22-3]
    except (IndexError, ValueError):
        return None


def write(apex_dir: Path, pid: int | None = None) -> Path:
    p = path(apex_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    real_pid = pid if pid is not None else os.getpid()
    p.write_text(json.dumps({"pid": real_pid, "start": _proc_start_ticks(real_pid)}),
                 encoding="utf-8")
    return p


def _read_record(apex_dir: Path) -> dict | None:
    p = path(apex_dir)
    if not exists_safe(p):
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError, AttributeError):
        return None
    return data if isinstance(data, dict) else None


def read(apex_dir: Path) -> int | None:
    record = _read_record(apex_dir)
    if record is None:
        return None
    pid = record.get("pid")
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
    record = _read_record(apex_dir)
    if record is None:
        return False
    pid = record.get("pid")
    if not isinstance(pid, int):
        return False
    if not (alive_fn or _default_alive)(pid):
        return False
    recorded_start = record.get("start")
    if not isinstance(recorded_start, int):
        return True  # identity unknown at write time -- signal-0 is all we have
    current_start = _proc_start_ticks(pid)
    if current_start is None:
        return True  # identity unknown NOW -- degrade to signal-0, not a refusal
    return current_start == recorded_start


def acquire(apex_dir: Path, pid: int | None = None, *, alive_fn=None) -> bool:
    """Atomic check-and-write: the ONE call a caller should use to claim this
    apex's lock, replacing the old `is_running()` (check) followed later by
    `write()` (write) -- two operations with a race window between them. On
    an unheld (or stale, dead-holder) lock this creates it and returns
    `True`. On a lock genuinely held by a live process (per `is_running`'s
    identity-aware check) this returns `False` and leaves the existing lock
    untouched -- the caller must refuse the launch, never retry past a live
    holder."""
    real_pid = pid if pid is not None else os.getpid()
    record = json.dumps({"pid": real_pid, "start": _proc_start_ticks(real_pid)}).encode("utf-8")
    p = path(apex_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    for _ in range(2):  # one real attempt + one retry after stealing a stale lock
        try:
            fd = os.open(str(p), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            if is_running(apex_dir, alive_fn=alive_fn):
                return False
            # Stale: the recorded holder is not (recognizably) alive. Steal
            # the lock and retry the atomic create exactly once more.
            try:
                p.unlink()
            except FileNotFoundError:
                pass
            continue
        else:
            try:
                os.write(fd, record)
            finally:
                os.close(fd)
            return True
    return False  # lost the steal-then-recreate race too -- refuse, don't raise


def clear(apex_dir: Path) -> None:
    try:
        path(apex_dir).unlink()
    except FileNotFoundError:
        pass
