"""Shared `Path.exists()`/`Path.is_dir()` wrappers that degrade to `False`
(never raise) on a permission-denied or otherwise broken path.

`pathlib.Path.exists()`/`.is_dir()` call `os.stat()` under the hood, whose
error-normalization set (`pathlib._IGNORED_ERRNOS`, py3.10.12 --
`ENOENT`/`ENOTDIR`/`EBADF`/`ELOOP`) does NOT include `EACCES` -- so a
`PermissionError` (routine on the Home screen's `targets/<apex>/` tree:
arsenal tools run as root inside the Kali container and write into the
mounted scope dir, leaving it root-owned from the operator's own,
unprivileged shell) propagates straight out of `.exists()`/`.is_dir()`
rather than reading as "doesn't exist" -- and `.is_dir()` additionally
raises `OSError: ENAMETOOLONG` on a pathologically long component, which
is excluded from the ignored set for the same reason.

Every leaf reader reachable from the Home screen's no-arg entry point
(`picker.scan_never_run`/`has_run_history`, `telemetry.parse_events`,
`runlock.read`, `launch._apex_dir_and_refusal`) that used to gate on the
stdlib method directly now routes through here instead, so ONE unreadable
target directory degrades that one row/apex to absent/refused rather than
crashing the WHOLE scan (`HomeApp._rescan`/`_activate`/`_open_hunt_card`)."""
from __future__ import annotations

from pathlib import Path


def exists_safe(path: Path) -> bool:
    try:
        return Path(path).exists()
    except OSError:
        return False


def is_dir_safe(path: Path) -> bool:
    try:
        return Path(path).is_dir()
    except OSError:
        return False
