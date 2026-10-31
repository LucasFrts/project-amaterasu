"""Entry point: `python3 -m amaterasu.agent.tui [<apex>]`.

With an apex: if no run is already live for it, this SPAWNS a fresh
orchestrator run the moment `_ensure_running`'s fail-closed preflight
(`home_launch.plan_hunt`) allows it -- with NO confirm card and no keypress.
That is a deliberate, plan-sanctioned asymmetry with the Home screen below
(Task 5 spec: "main(['<apex>']) still bypasses Home entirely -- the
documented one-arg path does not change"), not an oversight: treat a bare
apex argument as "start-or-attach", never as read-only. When the preflight
instead REFUSES to spawn (most commonly: no `program.txt`, since that file
lives in the operator's `--scope` dir and the orchestrator never writes one
into `targets/<apex>/`) but the target directory already holds a prior run
(`state.json` or `events.jsonl` -- `picker.has_run_history`), this attaches
read-only to that prior run instead of exiting with an error: refusing a
NEW launch is correct, but it is a launch decision, not a view decision, and
most real target dirs on disk have exactly this shape (Findings 1/6). Only a
target with neither a live run nor any run history is a hard refusal.

With no argument, the Home screen (`home.screen.HomeApp`) opens over
`config.TARGETS_DIR`: it reads each target's derived brief and lets the
operator attach to an already-running or previously-run target, start a
full hunt, run one segment of the pipeline, or run one arsenal tool, the
launch actions each behind a confirm card that shows the exact argv before
anything spawns (see `agent/tui/README.md`). Home performs its own spawn
(via the `spawn_fn` injected below, so a real launch gets the correct cwd)
when the operator confirms a launch card; `main` never spawns that SAME
CONFIRMED argv a second time -- it only decides, from what Home reports,
whether a (possibly fresh) orchestrator needs to be attached to. This is
separate from the one-arg form above, which `main` itself spawns directly
with no card at all.
Run from the PARENT of this repo checkout (the import root) -- see CLAUDE.md
"Package Rooting"."""
from __future__ import annotations

import sys
from pathlib import Path

from amaterasu.agent import config, runlock
from amaterasu.agent.tui import picker
from amaterasu.agent.tui.app import CockpitApp
from amaterasu.agent.tui.home import launch as home_launch
from amaterasu.agent.tui.home import spawn as home_spawn
from amaterasu.agent.tui.home.launch import LaunchPlan
from amaterasu.agent.tui.home.screen import HomeApp

# Thin re-export of the ONE real spawn implementation (Task 8 survivor 1:
# this module and `home/screen.py` used to each carry a byte-similar copy,
# kept in sync only by comment -- `home.spawn.default_spawn` is now the
# single implementation). Kept as a module-level name, not inlined at each
# call site, so a test can still monkeypatch `M._default_spawn` to pin this
# path's own behavior without touching the real process-spawning module.
_default_spawn = home_spawn.default_spawn


def _ensure_running(apex: str, apex_dir: Path, *, spawn_fn=None, is_running_fn=None,
                     targets_dir=None) -> LaunchPlan | None:
    """Spawn the orchestrator for `apex` unless a live run already holds its
    pidfile -- gated through `home_launch.plan_hunt`'s fail-closed preflight
    (safe-token check, `program.txt` presence, not-already-running). This
    replicates only the PREFLIGHT half of the gate every Home-screen hunt
    card goes through (`home_launch.is_launchable(plan)`) -- NOT the other
    half, the confirm-card keypress (`screen.py`'s own docstring: both
    `is_launchable(plan)` AND a keypress on an open card are required before
    Home's `spawn_fn` is called). The one-arg CLI form this function serves
    has no keypress step by design (see this module's docstring), so calling
    this function DOES spawn a fresh, unconfirmed hunt the instant the
    preflight allows it -- callers must not read "gated through the same
    preflight" as "gated the same as Home" (Finding 3: a previous revision
    of this docstring claimed that parity and did not have it).

    This also used to call `picker.launch_argv_for` directly with no gate at
    all, so a bare CLI apex with no scope file, or an empty apex
    (`config.TARGETS_DIR / ""` is `TARGETS_DIR` itself, which `.is_dir()` so
    the old no-op check never caught it), spawned an unconfirmed orchestrator
    anyway.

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
    try:
        (spawn_fn or _default_spawn)(list(plan.argv))
    except OSError as exc:
        # Task 8 survivor 1: a spawn failure (home.spawn's own log-path
        # setup, or Popen itself) must not crash this one-arg CLI path with
        # a raw traceback -- report it the same way every other preflight
        # refusal above is reported (`main` prints `refusal.refusal`).
        return LaunchPlan(kind="hunt", argv=(), summary=plan.summary,
                           refusal=f"spawn falhou: {exc}")
    return None


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv:
        apex = argv[0]
        # Task 7 minor: validate the CLI apex's character safety BEFORE
        # building `apex_dir` at all -- `_ensure_running`'s own preflight
        # (`home_launch.plan_hunt` -> `_is_safe_token`) already refuses a
        # `..`-shaped apex for the LAUNCH decision, but this function's own
        # read-only ATTACH fallback below (`picker.has_run_history(apex_dir)`)
        # used to run against the SAME unsafe `apex_dir` regardless, so a
        # `..`-shaped or absolute CLI apex could attach the cockpit
        # read-only to a real directory outside `targets/` that happens to
        # have its own `state.json`/`events.jsonl`.
        if not home_launch._is_safe_token(apex):
            print(f"'{apex}' is not a usable target name (unsafe characters)")
            return 1
        apex_dir = config.TARGETS_DIR / apex
        if not apex_dir.is_dir():
            print(f"no run found for {apex} (looked in {apex_dir})")
            return 1
        refusal = _ensure_running(apex, apex_dir, targets_dir=config.TARGETS_DIR)
        if refusal is not None:
            print(refusal.refusal or refusal.summary)
            if not picker.has_run_history(apex_dir):
                # Nothing to spawn AND nothing to view -- a hard refusal.
                return 1
            # The preflight refused a FRESH launch (most commonly: no
            # program.txt, which lives in --scope, never in targets/<apex>/)
            # -- but this directory already holds a prior or current run.
            # That is still a valid read-only attach target (Findings 1/6);
            # only a target with neither a live run nor any run history
            # returns non-zero above.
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
        # `launched` stays None) when the target was already running OR had
        # run before (`picker.has_run_history`) at keypress time, so the
        # operator never confirmed a launch here. Re-verify and attach
        # directly -- do NOT fall back to `_ensure_running`/`plan_hunt`: if
        # the run ended in the gap between that keypress and `main` reading
        # `selected_apex` back (Textual teardown), a fresh, unconfirmed hunt
        # must not spawn on the same keypress that only ever meant "attach"
        # (Review Focus: "One keypress must never start traffic").
        #
        # "ended" (no longer running) is NOT "nothing to attach to" --
        # Findings 2/4/6: a run that finished is still readable as long as
        # it left a `state.json`/`events.jsonl` behind; only a target with
        # neither a live pidfile nor any run history is truly nothing to
        # attach to (this can only happen here if the directory vanished
        # out from under Home between scan and keypress).
        apex_dir = config.TARGETS_DIR / apex
        if not runlock.is_running(apex_dir) and not picker.has_run_history(apex_dir):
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
        # `home_app.tool_log_path` (Finding 8) is the path `HomeApp._confirm_card`
        # recorded from the real `spawn_fn`'s redirected stdout/stderr --
        # named explicitly so the run is re-readable later instead of only
        # existing on whatever terminal happened to still be open when the
        # detached child wrote to it.
        tool_log_path = getattr(home_app, "tool_log_path", None)
        tool_log_error = getattr(home_app, "tool_log_error", None)
        if tool_log_path is not None:
            print(f"spawned: {' '.join(plan.argv)} -- output: {tool_log_path}")
        elif tool_log_error is not None:
            # `home.spawn.default_spawn` degraded all the way to an
            # un-redirected launch -- tell the operator the truth about
            # where the output is (nowhere) rather than staying silent
            # about it, which is exactly the Finding-8 failure mode.
            print(f"spawned: {' '.join(plan.argv)} -- {tool_log_error}")
        else:
            print(f"spawned: {' '.join(plan.argv)}")
        return 0

    app = CockpitApp(apex)
    app.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
