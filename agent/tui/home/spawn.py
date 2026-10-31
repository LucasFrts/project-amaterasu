"""Shared detached-process spawn for the Home screen and the one-arg CLI
launcher (`agent/tui/__main__.py`).

Task 8 survivor 1 (deduplicated first, per the redesign audit): `screen.py`
and `__main__.py` used to each carry a byte-similar copy of this function
(`parents[3]` vs `parents[4]` kept in sync only by comment) -- a fix to one
could silently not land in the other. One implementation here; both modules
use it directly as their default `spawn_fn` rather than re-deriving it.

The old shape did two things wrong, both now fixed:

1. `log_path.parent.mkdir(...)` / `open(log_path, "wb")` had no
   `except OSError` -- a root-owned `evidence/` dir (routine: arsenal tools
   run as root in the Kali container and write into the mounted scope dir)
   or `evidence` existing as a plain FILE (`FileExistsError` from `mkdir`)
   crashed the whole caller. `default_spawn` now falls back once to an
   alternate writable path under the apex's own target dir, and only then
   to no redirection at all -- recording the reason either way rather than
   silently dropping the evidence log (the thing Finding 8 existed to
   prevent).
2. The parent's `log_file` handle, once `Popen` dup'd it, was never closed
   -- one leaked fd per tool launch, for the remaining life of the process,
   even on the SUCCESS path. `default_spawn` now closes it in a
   `try/finally` around the `Popen` call.

Callers that need "never raises out of `on_key`" (the Home screen's confirm
card) must still catch `SpawnFailure` themselves -- this module's job is
degrading every FIXABLE failure (log path setup) silently-but-honestly, not
pretending a `Popen` that could not start at all actually started one."""
from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Sequence

from amaterasu.agent.tui import picker

# parents[4] of THIS file is the import root (the directory holding the
# package) -- same derivation `screen.py`/`__main__.py` used before this
# module existed (one level deeper for `screen.py`, since `home/` sits one
# directory below `agent/tui/`), computed once instead of twice.
_IMPORT_ROOT = Path(__file__).resolve().parents[4]


class SpawnFailure(OSError):
    """Raised when `Popen` itself fails to start the process (not a
    log-path problem -- the process never existed). Subclasses `OSError`
    so a caller that already does `except OSError` to catch a raw `Popen`
    failure (e.g. a test double's `spawn_fn`) catches this too, with one
    handler."""


def _fallback_log_path(tool_log_path: Path) -> Path:
    """A second, best-effort evidence-log location when the one
    `picker.tool_log_path` names can't be opened (its `evidence/` parent
    can't be created, or exists but is unwritable -- typically root-owned
    from a prior container-run tool). Lands directly under the apex's own
    target dir (`tool_log_path`'s grandparent -- `.../evidence/<file>` ->
    `.../<file>`), which is always a directory this operator's own hunt
    already owns; never the operator's shell cwd or a hardcoded /tmp."""
    apex_dir = tool_log_path.parent.parent
    return apex_dir / tool_log_path.name


def _open_log(tool_log_path: Path) -> tuple[object | None, Path | None, str | None]:
    """Returns (file_or_None, path_actually_opened_or_None, error_or_None).
    Tries `tool_log_path`, then the one fallback above, then gives up
    (fully un-redirected) -- never raises."""
    for candidate in (tool_log_path, _fallback_log_path(tool_log_path)):
        try:
            candidate.parent.mkdir(parents=True, exist_ok=True)
            f = open(candidate, "wb")
        except OSError:
            continue
        return f, candidate, None
    return None, None, (
        f"could not open an evidence log at {tool_log_path} or a fallback under "
        f"{tool_log_path.parent.parent} -- tool output is NOT being captured "
        "(spawned un-redirected)")


def default_spawn(argv: list[str]):
    """Spawn `argv` as a detached, new-session child. Redirects
    stdout/stderr to the evidence log `picker.tool_log_path(argv)` names
    when `argv` is a tool invocation (`None` for a hunt/phases orchestrator
    launch, which writes its own `events.jsonl` and needs no separate
    capture).

    Never raises on a log-path setup problem (Task 8 survivor 1 / Finding
    8) -- see `_open_log`. The returned `Popen` carries two attributes a
    caller can read back:
      - `tool_log_path`: the path actually used, or `None` if un-redirected.
      - `log_setup_error`: `None` on success, else the reason named above --
        a caller (the Home screen's confirm card, `__main__.main`) should
        surface this to the operator rather than silently losing it.

    Raises `SpawnFailure` when `Popen` itself fails (the process could not
    be started at all) -- NOT swallowed here; the caller is responsible for
    catching it and keeping its own UI alive (the confirm card must not let
    this unwind out of `on_key`)."""
    wanted_log_path = picker.tool_log_path(argv)
    log_file = None
    log_path: Path | None = None
    log_setup_error: str | None = None

    if wanted_log_path is not None:
        log_file, log_path, log_setup_error = _open_log(wanted_log_path)

    try:
        if log_file is not None:
            proc = subprocess.Popen(argv, start_new_session=True, cwd=str(_IMPORT_ROOT),
                                     stdout=log_file, stderr=log_file)
        else:
            proc = subprocess.Popen(argv, start_new_session=True, cwd=str(_IMPORT_ROOT))
    except OSError as exc:
        raise SpawnFailure(f"failed to start {argv!r}: {exc}") from exc
    finally:
        # `Popen` dups whatever fd it was given -- the PARENT's copy must be
        # closed here regardless of whether `Popen` succeeded or raised, or
        # it leaks for the remaining life of this process (previously never
        # closed on EITHER path).
        if log_file is not None:
            log_file.close()

    proc.tool_log_path = log_path
    proc.log_setup_error = log_setup_error
    return proc
