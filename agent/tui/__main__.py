"""Entry point: `python3 -m amaterasu.agent.tui [<apex>]`.

With an apex, attaches the cockpit to that run. With no argument, the Home
screen (`home.screen.HomeApp`) opens over `config.TARGETS_DIR`: it reads each
target's derived brief and lets the operator attach to an already-running
target, start a full hunt, run one segment of the pipeline, or run one
arsenal tool, each behind a confirm card that shows the exact argv before
anything spawns (see `agent/tui/README.md`). Home performs its own spawn (via
the `spawn_fn` injected below, so a real launch gets the correct cwd) when the
operator confirms a launch card; `main` never spawns that same argv a second
time -- it only decides, from what Home reports, whether a (possibly fresh)
orchestrator needs to be attached to.
Run from the PARENT of this repo checkout (the import root) -- see CLAUDE.md
"Package Rooting"."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from amaterasu.agent import config, runlock
from amaterasu.agent.tui.app import CockpitApp
from amaterasu.agent.tui.home.screen import HomeApp

# parents[3] of this file is the import root (the directory holding the package).
_IMPORT_ROOT = Path(__file__).resolve().parents[3]


def _default_spawn(argv: list[str]):  # pragma: no cover - real detached process
    return subprocess.Popen(argv, start_new_session=True, cwd=str(_IMPORT_ROOT))


def _ensure_running(apex: str, apex_dir: Path, *, spawn_fn=None, is_running_fn=None) -> None:
    """Spawn the orchestrator for `apex` unless a live run already holds its pidfile."""
    running = (is_running_fn or runlock.is_running)(apex_dir)
    if not running:
        from amaterasu.agent.tui import picker
        (spawn_fn or _default_spawn)(picker.launch_argv_for(apex))


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv:
        apex = argv[0]
        apex_dir = config.TARGETS_DIR / apex
        if not apex_dir.is_dir():
            print(f"no run found for {apex} (looked in {apex_dir})")
            return 1
        _ensure_running(apex, apex_dir)
        app = CockpitApp(apex)
        app.run()
        return 0

    home_app = HomeApp(targets_dir=config.TARGETS_DIR, spawn_fn=_default_spawn)
    home_app.run()
    apex = home_app.selected_apex
    if apex is None:
        return 0

    if home_app.launched is None:
        # Plain attach: no launch was confirmed on Home, so the orchestrator
        # for this apex may or may not already be running.
        apex_dir = config.TARGETS_DIR / apex
        _ensure_running(apex, apex_dir)
    # else: a launch plan was confirmed. Home already spawned its argv
    # itself (through the `spawn_fn` injected above), so `main` must not
    # spawn it again -- it only attaches the cockpit the operator expects
    # to land in.

    app = CockpitApp(apex)
    app.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
