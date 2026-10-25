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
from amaterasu.agent.tui.home import launch as home_launch
from amaterasu.agent.tui.home.launch import LaunchPlan
from amaterasu.agent.tui.home.screen import HomeApp

# parents[3] of this file is the import root (the directory holding the package).
_IMPORT_ROOT = Path(__file__).resolve().parents[3]


def _default_spawn(argv: list[str]):  # pragma: no cover - real detached process
    return subprocess.Popen(argv, start_new_session=True, cwd=str(_IMPORT_ROOT))


def _ensure_running(apex: str, apex_dir: Path, *, spawn_fn=None, is_running_fn=None,
                     targets_dir=None) -> LaunchPlan | None:
    """Spawn the orchestrator for `apex` unless a live run already holds its
    pidfile -- gated through `home_launch.plan_hunt`'s fail-closed preflight
    (safe-token check, `program.txt` presence, not-already-running), the
    SAME gate every Home-screen hunt card goes through. This used to call
    `picker.launch_argv_for` directly with no gate at all, so a bare CLI
    apex with no scope file, or an empty apex (`config.TARGETS_DIR / ""` is
    `TARGETS_DIR` itself, which `.is_dir()` so the old no-op check never
    caught it), spawned an unconfirmed orchestrator anyway.

    Returns the refused `LaunchPlan` when the preflight declines (nothing is
    spawned), or `None` when either the run was already live or a fresh one
    was spawned successfully."""
    running = (is_running_fn or runlock.is_running)(apex_dir)
    if running:
        return None
    base = targets_dir if targets_dir is not None else config.TARGETS_DIR
    plan = home_launch.plan_hunt(apex, targets_dir=base, is_running=False)
    if not home_launch.is_launchable(plan):
        return plan
    (spawn_fn or _default_spawn)(list(plan.argv))
    return None


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv:
        apex = argv[0]
        apex_dir = config.TARGETS_DIR / apex
        if not apex_dir.is_dir():
            print(f"no run found for {apex} (looked in {apex_dir})")
            return 1
        refusal = _ensure_running(apex, apex_dir, targets_dir=config.TARGETS_DIR)
        if refusal is not None:
            print(refusal.refusal or refusal.summary)
            return 1
        app = CockpitApp(apex)
        app.run()
        return 0

    home_app = HomeApp(targets_dir=config.TARGETS_DIR, spawn_fn=_default_spawn)
    home_app.run()
    apex = home_app.selected_apex
    if apex is None:
        return 0

    plan = home_app.launched
    if plan is None:
        # Plain attach: `HomeApp._activate` only takes this path (no card,
        # `launched` stays None) when `is_running_fn` was already True at
        # keypress time, so the operator never confirmed a launch here.
        # Re-verify and attach directly -- do NOT fall back to
        # `_ensure_running`/`plan_hunt`: if the run ended in the gap between
        # that keypress and `main` reading `selected_apex` back (Textual
        # teardown), a fresh, unconfirmed hunt must not spawn on the same
        # keypress that only ever meant "attach" (Review Focus: "One
        # keypress must never start traffic").
        apex_dir = config.TARGETS_DIR / apex
        if not runlock.is_running(apex_dir):
            print(f"run for {apex} ended before attach -- nothing to attach to "
                  "(re-run to start a new hunt)")
            return 0
        app = CockpitApp(apex)
        app.run()
        return 0

    # A launch plan was confirmed. Home already spawned its argv itself
    # (through the `spawn_fn` injected above), so `main` must not spawn it
    # again -- it only decides what to do with the result.
    if plan.kind == "tool":
        # `arsenal/runner.py` writes no `events.jsonl`, so attaching the
        # cockpit here would render a stale or unrelated hunt run instead of
        # the tool that actually launched, while also handing the TTY to
        # Textual with nowhere readable for the detached tool's own output
        # to land. Report the spawned argv and return to the shell instead.
        print(f"spawned: {' '.join(plan.argv)}")
        return 0

    app = CockpitApp(apex)
    app.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
