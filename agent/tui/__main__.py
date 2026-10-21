"""Entry point: `python3 -m amaterasu.agent.tui [<apex>]`.

With an apex, attaches the cockpit to that run. With no argument, a target picker
lists `config.TARGETS_DIR`; the chosen target is attached if its orchestrator is
already running, otherwise the orchestrator is spawned detached and then attached.
Run from the PARENT of this repo checkout (the import root) -- see CLAUDE.md
"Package Rooting"."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from amaterasu.agent import config, runlock
from amaterasu.agent.tui import picker
from amaterasu.agent.tui.app import CockpitApp

# parents[3] of this file is the import root (the directory holding the package).
_IMPORT_ROOT = Path(__file__).resolve().parents[3]


def _run_picker() -> str | None:
    app = picker.TargetPickerApp()
    app.run()
    return app.selected_apex


def _default_spawn(argv: list[str]):  # pragma: no cover - real detached process
    return subprocess.Popen(argv, start_new_session=True, cwd=str(_IMPORT_ROOT))


def _ensure_running(apex: str, apex_dir: Path, *, spawn_fn=None, is_running_fn=None) -> None:
    """Spawn the orchestrator for `apex` unless a live run already holds its pidfile."""
    running = (is_running_fn or runlock.is_running)(apex_dir)
    if not running:
        (spawn_fn or _default_spawn)(picker.launch_argv_for(apex))


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv:
        apex = argv[0]
    else:
        apex = _run_picker()
        if apex is None:
            return 0

    apex_dir = config.TARGETS_DIR / apex
    if not apex_dir.is_dir():
        print(f"no run found for {apex} (looked in {apex_dir})")
        return 1

    _ensure_running(apex, apex_dir)
    app = CockpitApp(apex)
    app.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
