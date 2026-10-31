"""Tests for the Home screen (`agent.tui.home.screen.HomeApp`) -- Task 4.

Review Focus (the plan): spawning a hunt sends real attack traffic at a
third party under a bug-bounty ROE, so the launcher is a GATE, not a
convenience. Every test here that touches `spawn_fn` asserts on its call
COUNT and the exact argv it received -- never by eyeballing a rendered
card."""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import pytest

from amaterasu.agent.tui.home import brief as home_brief
from amaterasu.agent.tui.home.screen import HomeApp, render_list_text

TIMEOUT = 15


def _run(coro):
    return asyncio.run(asyncio.wait_for(coro, timeout=TIMEOUT))


def _seed_target(tmp_path, apex, *, phase="recon", subdomains=None, events=None,
                  scope=True):
    d = tmp_path / apex
    d.mkdir(parents=True, exist_ok=True)
    if scope:
        (d / "program.txt").write_text(f"{apex}\n", encoding="utf-8")
    state = {"phase": phase}
    if subdomains is not None:
        state["subdomains"] = subdomains
    (d / "state.json").write_text(json.dumps(state), encoding="utf-8")
    if events is not None:
        with (d / "events.jsonl").open("w", encoding="utf-8") as f:
            for ev in events:
                f.write(json.dumps(ev) + "\n")
    return d


def _spawn_recorder():
    calls: list[list[str]] = []

    def _spawn(argv):
        calls.append(list(argv))
        return object()

    return _spawn, calls


def _never_running(_apex_dir):
    return False


def _always_running(_apex_dir):
    return True


# ---------------------------------------------------------------------------
# env/clock wiring into motion (findings 4/5)
# ---------------------------------------------------------------------------

def _live_brief(status="active"):
    return home_brief.Brief(
        apex="a.com", headline="x", facts=(), next_move="x", blockers=(),
        status=status, glyph="▶",
    )


# ---------------------------------------------------------------------------
# Task 8 survivor 3 -- a sandbox apex must carry a visible marker in the
# rendered list; a live apex must not.
# ---------------------------------------------------------------------------

def test_render_list_text_marks_a_sandbox_apex_but_not_a_live_one():
    rows = [{"apex": "juiceshop", "phase": "hunt"}, {"apex": "acme.com", "phase": "hunt"}]
    briefs = {
        "juiceshop": _live_brief("inactive"),
        "acme.com": home_brief.Brief(apex="acme.com", headline="x", facts=(),
                                      next_move="x", blockers=(), status="inactive",
                                      glyph="■"),
    }
    text = render_list_text(rows, briefs, 0, now=0.0, env={})
    lines = text.split("\n")
    sandbox_line = next(l for l in lines if "juiceshop" in l)
    live_line = next(l for l in lines if "acme.com" in l)
    assert "SANDBOX" in sandbox_line
    assert "SANDBOX" not in live_line


def test_live_row_spinner_is_static_resting_frame_under_term_dumb():
    """Finding 4/5: `env` must actually be consulted. Without the wiring,
    this is indistinguishable from `motion.spinner_frame` never being
    called at all -- this test fails if `_LIVE_STATUSES` row rendering
    ignores `env`."""
    rows = [{"apex": "a.com", "phase": "hunt"}]
    briefs = {"a.com": _live_brief("active")}
    text_t0 = render_list_text(rows, briefs, 0, now=0.0, env={"TERM": "dumb"})
    text_t1 = render_list_text(rows, briefs, 0, now=5.0, env={"TERM": "dumb"})
    assert text_t0 == text_t1
    from amaterasu.agent.tui.home import motion
    assert motion.spinner_frame(0.0, env={"TERM": "dumb"}) in text_t0


def test_live_row_spinner_varies_with_clock_when_motion_enabled():
    """The companion case: with motion enabled (a plain `{}` env), the
    frame genuinely differs as `now` advances -- this fails if the spinner
    is a fixed string rather than a real function of `self.clock()`."""
    rows = [{"apex": "a.com", "phase": "hunt"}]
    briefs = {"a.com": _live_brief("active")}
    text_t0 = render_list_text(rows, briefs, 0, now=0.0, env={})
    text_t1 = render_list_text(rows, briefs, 0, now=0.5, env={})
    assert text_t0 != text_t1


def test_stalled_row_never_gets_a_spinner_frame():
    """A dead run must never read as animated/live (the exact lie
    `liveness.py` exists to prevent) -- the spinner is for `_LIVE_STATUSES`
    only."""
    rows = [{"apex": "a.com", "phase": "hunt"}]
    briefs = {"a.com": _live_brief("stalled")}
    from amaterasu.agent.tui.home import motion
    text = render_list_text(rows, briefs, 0, now=1.0, env={})
    assert motion.spinner_frame(1.0, env={}) not in text.split()


def test_home_app_render_list_passes_its_own_clock_and_env(tmp_path, monkeypatch):
    """End-to-end: the injected `clock`/`env` on `HomeApp` itself reach
    `render_list_text`, not just the pure function in isolation."""
    _seed_target(tmp_path, "a.com", events=[
        {"type": "session_start", "ts": "2026-01-01T00:00:00Z", "phase": "hunt"},
    ])

    async def go():
        spawn, _ = _spawn_recorder()
        calls = []
        real_clock = [100.0]

        def clock():
            return real_clock[0]

        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_always_running,
                      clock=clock, env={"TERM": "dumb"})
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            # Must not crash, and must consult self.env (TERM=dumb) rather
            # than raising or ignoring it.
            from textual.widgets import Static
            list_text = str(app.query_one("#target-list", Static).render())
            assert "a.com" in list_text

    _run(go())


# ---------------------------------------------------------------------------
# Mount / render
# ---------------------------------------------------------------------------

def test_both_rows_render_and_first_is_selected(tmp_path):
    _seed_target(tmp_path, "a.com", subdomains=[{"host": "www.a.com", "live": True}])
    _seed_target(tmp_path, "b.com")

    async def go():
        spawn, _ = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            from textual.widgets import Static
            list_text = app.query_one("#target-list", Static).render()
            brief_text = app.query_one("#brief", Static).render()
            assert "a.com" in str(list_text)
            assert "b.com" in str(list_text)
            assert str(list_text).splitlines()[0].startswith(">")
            assert "a.com" in str(brief_text)

    _run(go())


def test_moving_selection_rerenders_brief_for_the_new_apex(tmp_path):
    _seed_target(tmp_path, "a.com")
    _seed_target(tmp_path, "b.com")

    async def go():
        spawn, _ = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("down")
            from textual.widgets import Static
            brief_text = str(app.query_one("#brief", Static).render())
            assert "b.com" in brief_text
            assert "a.com" not in brief_text

    _run(go())


def test_empty_targets_dir_shows_empty_state_no_crash_no_stale_brief(tmp_path):
    async def go():
        spawn, _ = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            from textual.widgets import Static
            empty = app.query_one("#empty-state", Static)
            assert "hidden" not in empty.classes
            assert "n" in str(empty.render())
            brief_text = str(app.query_one("#brief", Static).render())
            assert brief_text == ""
            # 'n' with no target selected must not crash.
            await pilot.press("n")
            await pilot.pause()

    _run(go())


# ---------------------------------------------------------------------------
# The launcher-as-gate review focus
# ---------------------------------------------------------------------------

def test_phase_card_with_no_phase_selected_refuses_and_does_not_spawn(tmp_path):
    _seed_target(tmp_path, "a.com")

    async def go():
        spawn, calls = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("p")
            await pilot.pause()
            from textual.widgets import Static
            card_text = str(app.query_one("#confirm-card", Static).render())
            assert "recusado" in card_text
            await pilot.press("enter")
            await pilot.pause()
            assert calls == []

    _run(go())


def test_one_keypress_never_spawns_n_then_enter_spawns_exactly_once(tmp_path):
    _seed_target(tmp_path, "a.com")

    async def go():
        spawn, calls = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("n")
            await pilot.pause()
            assert calls == []  # the card is open, nothing spawned yet
            from amaterasu.agent.tui.home import launch as home_launch
            expected_plan = home_launch.plan_hunt("a.com", targets_dir=tmp_path)
            await pilot.press("enter")
            await pilot.pause()
            assert len(calls) == 1
            assert calls[0] == list(expected_plan.argv)

    _run(go())


def test_escape_closes_card_without_spawning_second_escape_quits(tmp_path):
    _seed_target(tmp_path, "a.com")

    async def go():
        spawn, calls = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("n")
            await pilot.pause()
            await pilot.press("escape")
            await pilot.pause()
            assert calls == []
            from textual.widgets import Static
            card = app.query_one("#confirm-card", Static)
            assert "hidden" in card.classes
            assert app.is_running  # first escape did not quit the app
            await pilot.press("escape")
            await pilot.pause()

    _run(go())
    # app.run_test() exits its context cleanly either way; the real
    # assertion is that the FIRST escape (above) did not call app.exit().


def test_q_also_closes_an_open_card_matching_readme(tmp_path):
    """README.md: "`q`/`escape` close an open card (one layer), or quit
    with none open" -- the code only ever implemented the `escape` half."""
    _seed_target(tmp_path, "a.com")

    async def go():
        spawn, calls = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("n")
            await pilot.pause()
            await pilot.press("q")
            await pilot.pause()
            assert calls == []
            from textual.widgets import Static
            card = app.query_one("#confirm-card", Static)
            assert "hidden" in card.classes
            assert app.is_running  # the card closed; the app itself did not quit

    _run(go())


# ---------------------------------------------------------------------------
# Task 9 -- the one `launch._extra_opts` flag reachable from Home: `c` on
# an open hunt/phases card toggles `--crawl`. Pins the decision (option a)
# so it cannot drift back to "built, unreachable".
# ---------------------------------------------------------------------------

def test_c_toggles_crawl_flag_on_hunt_card_and_argv_updates(tmp_path):
    _seed_target(tmp_path, "a.com")

    async def go():
        spawn, calls = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("n")
            await pilot.pause()
            from textual.widgets import Static
            card_text = str(app.query_one("#confirm-card", Static).render())
            assert "--crawl: desativado" in card_text
            assert "--crawl" not in app._card_plan.argv

            await pilot.press("c")
            await pilot.pause()
            card_text = str(app.query_one("#confirm-card", Static).render())
            assert "--crawl: ativado" in card_text
            assert "--crawl" in app._card_plan.argv

            await pilot.press("enter")
            await pilot.pause()
            assert len(calls) == 1
            assert "--crawl" in calls[0]

    _run(go())


def test_c_toggles_crawl_flag_off_again(tmp_path):
    _seed_target(tmp_path, "a.com")

    async def go():
        spawn, calls = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("n")
            await pilot.pause()
            await pilot.press("c")
            await pilot.pause()
            await pilot.press("c")
            await pilot.pause()
            assert "--crawl" not in app._card_plan.argv

    _run(go())


def test_crawl_flag_resets_fresh_on_each_card_open(tmp_path):
    """A stale toggle from a previous visit must never silently carry over
    onto a launch the operator did not just choose."""
    _seed_target(tmp_path, "a.com")

    async def go():
        spawn, calls = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("n")
            await pilot.pause()
            await pilot.press("c")
            await pilot.pause()
            await pilot.press("escape")
            await pilot.pause()
            await pilot.press("n")
            await pilot.pause()
            assert "--crawl" not in app._card_plan.argv

    _run(go())


def test_tool_card_shows_warning_for_a_requires_confirmation_tool(tmp_path):
    _seed_target(tmp_path, "a.com")

    def registry_fn():
        return [{
            "name": "sqlmap", "category": "sqli", "engine": "kali",
            "invoke": "sqlmap {target}", "target_arg": "target",
            "scope_required": True, "safety": "active", "output": "lines",
            "requires_confirmation": True, "when_to_use": "x",
            "what_for": "automates SQLi exploitation", "avoid_when": "destructive",
        }]

    async def go():
        spawn, calls = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running,
                      registry_fn=registry_fn)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("t")
            await pilot.pause()
            from textual.widgets import Static
            card_text = str(app.query_one("#confirm-card", Static).render())
            assert "aviso" in card_text
            assert "sqlmap" in card_text
            # Task 10: a plain `enter` on an unarmed needs_confirm row must
            # refuse, naming what is missing -- `--confirm` is NOT in the
            # argv the card showed until the operator presses `c` first
            # (t -> down*n -> enter firing `--confirm` unsupervised was
            # exactly the bug this closes).
            assert "--confirm" not in app._card_plan.argv
            await pilot.press("enter")
            await pilot.pause()
            assert calls == []
            card_text = str(app.query_one("#confirm-card", Static).render())
            assert "recusado" in card_text
            assert "c" in card_text  # names the arming key

            await pilot.press("c")
            await pilot.pause()
            card_text = str(app.query_one("#confirm-card", Static).render())
            assert "--confirm" in app._card_plan.argv
            await pilot.press("enter")
            await pilot.pause()
            assert len(calls) == 1
            assert "--confirm" in calls[0]
            # Findings 1/6/10/13: the argv line the operator read on the
            # card must be BYTE-IDENTICAL to what spawn_fn actually
            # received -- this goes red if `--confirm` is ever appended
            # only after the card was read (the old `_confirm_card`
            # re-plan bug).
            assert "argv: " + " ".join(calls[0]) in card_text


def test_confirm_card_argv_always_matches_spawned_argv_for_any_tool(tmp_path):
    """Finding 1/6/10/13, generalized: whatever row is highlighted on the
    tool card, the rendered `argv:` line is exactly what gets spawned --
    never rebuilt with a different flag set after the keypress."""
    _seed_target(tmp_path, "a.com")

    def registry_fn():
        return [
            {"name": "subfinder", "category": "recon", "engine": "native",
             "invoke": "subfinder -d {target}", "target_arg": "target",
             "scope_required": True, "safety": "passive", "output": "lines",
             "requires_confirmation": False, "when_to_use": "x",
             "what_for": "passive subdomain enum", "avoid_when": ""},
            {"name": "fuxploider", "category": "upload", "engine": "kali",
             "invoke": "fuxploider -u {target}", "target_arg": "target",
             "scope_required": True, "safety": "exploit", "output": "lines",
             "requires_confirmation": True, "when_to_use": "x",
             "what_for": "automates file-upload exploitation",
             "avoid_when": "destructive writes"},
        ]

    async def go():
        spawn, calls = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running,
                      registry_fn=registry_fn)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("t")
            await pilot.pause()
            from textual.widgets import Static
            # Default highlight must be the passive tool, never the
            # exploit one, even though it is catalog index 1.
            assert app._tool_name == "subfinder"
            await pilot.press("down")
            await pilot.pause()
            assert app._tool_name == "fuxploider"
            card_text = str(app.query_one("#confirm-card", Static).render())
            assert "HUMAN-RUN ONLY" in card_text
            # Task 10: a needs_confirm row stays unarmed until `c` -- enter
            # before that is a refusal, not a spawn.
            await pilot.press("enter")
            await pilot.pause()
            assert calls == []
            await pilot.press("c")
            await pilot.pause()
            # Capture the armed card's argv BEFORE the confirming enter
            # closes it -- this is the byte-identical check (the card the
            # operator reads vs what spawn_fn receives next).
            armed_card_text = str(app.query_one("#confirm-card", Static).render())
            await pilot.press("enter")
            await pilot.pause()
            assert len(calls) == 1
            assert calls[0][4] == "fuxploider"
            assert "--confirm" in calls[0]
            assert "argv: " + " ".join(calls[0]) in armed_card_text

    _run(go())


def test_confirm_card_captures_tool_log_path_from_spawn_fn(tmp_path):
    """Finding 8: `_confirm_card` must capture whatever `log_path` the real
    `spawn_fn` attached to the object it returns (the redirected
    stdout/stderr destination for a detached tool child) onto
    `self.tool_log_path`, so `__main__.main` can report it instead of only
    the argv. A `spawn_fn` that returns an object with no such attribute
    (an older test double, or a non-tool plan) must leave it `None`, never
    raise."""
    _seed_target(tmp_path, "a.com")

    def registry_fn():
        return [{"name": "subfinder", "category": "recon", "engine": "native",
                 "invoke": "subfinder -d {target}", "target_arg": "target",
                 "scope_required": True, "safety": "passive", "output": "lines",
                 "requires_confirmation": False, "when_to_use": "x",
                 "what_for": "passive subdomain enum", "avoid_when": ""}]

    class _Proc:
        tool_log_path = Path("/tmp/evidence/tool-subfinder-20260101T000000Z.log")

    def spawn(argv):
        return _Proc()

    async def go():
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running,
                      registry_fn=registry_fn)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("t")
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()

        assert app.tool_log_path == _Proc.tool_log_path

    _run(go())


def test_confirm_card_tool_log_path_stays_none_without_the_attribute(tmp_path):
    """The degrade-don't-raise half of the same contract: a `spawn_fn` that
    returns a plain object (no `tool_log_path` attribute at all -- every
    existing test double in this file) must not raise, and must leave
    `app.tool_log_path` `None`."""
    _seed_target(tmp_path, "a.com")

    async def go():
        spawn, _ = _spawn_recorder()  # returns object(), no tool_log_path
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("n")
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()

        assert app.tool_log_path is None

    _run(go())


def test_tool_card_lets_operator_pick_a_different_tool_than_index_0(tmp_path):
    """Findings 2/9/11/14: `t` must not be a fixed invocation of catalog
    row 0 -- the operator can cycle to and launch any row."""
    _seed_target(tmp_path, "a.com")

    def registry_fn():
        return [
            {"name": "subfinder", "safety": "passive", "requires_confirmation": False,
             "what_for": "x", "avoid_when": ""},
            {"name": "httpx", "safety": "passive", "requires_confirmation": False,
             "what_for": "x", "avoid_when": ""},
            {"name": "nuclei", "safety": "passive", "requires_confirmation": False,
             "what_for": "x", "avoid_when": ""},
        ]

    async def go():
        spawn, calls = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running,
                      registry_fn=registry_fn)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("t")
            await pilot.pause()
            await pilot.press("down")
            await pilot.press("down")
            await pilot.pause()
            assert app._tool_name == "nuclei"
            await pilot.press("enter")
            await pilot.pause()
            assert len(calls) == 1
            assert calls[0][4] == "nuclei"

    _run(go())


def test_every_selectable_phase_is_reachable_by_a_card_key(tmp_path):
    """Findings 3/8/12: every token `selectable_phases()` returns must be
    toggleable by SOME keypress the card advertises -- goes red the moment
    `config.PHASES` outgrows the bound key vocabulary (today 1-9 + a..z),
    or the moment a phase is reachable but the card's catalog line omits
    or mislabels its key."""
    _seed_target(tmp_path, "a.com")
    from amaterasu.agent.tui.home import launch as home_launch
    from amaterasu.agent.tui.home.screen import _phase_key

    phases = home_launch.selectable_phases()

    async def go():
        spawn, calls = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("p")
            await pilot.pause()
            from textual.widgets import Static
            card_text = str(app.query_one("#confirm-card", Static).render())
            for i, phase in enumerate(phases):
                key = _phase_key(i)
                assert key is not None, f"phase '{phase}' has no bound key"
                assert f"{key}={phase}" in card_text
                await pilot.press(key)
                await pilot.pause()
            card_text = str(app.query_one("#confirm-card", Static).render())
            for phase in phases:
                assert phase in card_text  # all selected
            await pilot.press("enter")
            await pilot.pause()
            assert len(calls) == 1
            assert calls[0][calls[0].index("--phases") + 1] == ",".join(phases)

    _run(go())


def test_phase_card_never_advertises_a_key_range_wider_than_whats_bound(tmp_path):
    """Finding 3/8/12, the narrower regression this guards: the old
    `teclas 1-{len(phases)}` line claimed digit keys 10/11 existed when
    only 1-9 were bound."""
    _seed_target(tmp_path, "a.com")

    async def go():
        spawn, _ = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("p")
            await pilot.pause()
            from textual.widgets import Static
            card_text = str(app.query_one("#confirm-card", Static).render())
            assert "teclas 1-11" not in card_text
            assert "10=validate" not in card_text
            assert "11=report" not in card_text
            assert "a=validate" in card_text
            assert "b=report" in card_text

    _run(go())


def test_second_keypress_on_already_running_apex_is_refused_not_spawned(tmp_path):
    """Finding 7: `n`/`p`/`t` must consult `is_running_fn` just like `enter`
    does -- a running apex gets a refusal card, never a second concurrent
    orchestrator/tool invocation."""
    _seed_target(tmp_path, "a.com")

    async def go():
        spawn, calls = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_always_running)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("n")
            await pilot.pause()
            from textual.widgets import Static
            card_text = str(app.query_one("#confirm-card", Static).render())
            assert "recusado" in card_text
            await pilot.press("enter")
            await pilot.pause()
            assert calls == []

    _run(go())


def test_second_keypress_phase_and_tool_cards_also_refuse_when_running(tmp_path):
    _seed_target(tmp_path, "a.com")

    def registry_fn():
        return [{"name": "subfinder", "safety": "passive",
                 "requires_confirmation": False, "what_for": "x", "avoid_when": ""}]

    async def go():
        spawn, calls = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_always_running,
                      registry_fn=registry_fn)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            from textual.widgets import Static

            await pilot.press("p")
            await pilot.pause()
            await pilot.press("1")
            await pilot.pause()
            card_text = str(app.query_one("#confirm-card", Static).render())
            assert "recusado" in card_text
            await pilot.press("escape")
            await pilot.pause()

            await pilot.press("t")
            await pilot.pause()
            card_text = str(app.query_one("#confirm-card", Static).render())
            assert "recusado" in card_text

            await pilot.press("enter")
            await pilot.pause()
            assert calls == []

    _run(go())


def test_empty_targets_dir_n_opens_a_card_naming_a_real_next_step(tmp_path):
    """Finding 15: the empty-state text tells the operator to press `n`;
    that keypress must not be a silent no-op -- it must open a card (or
    otherwise surface a message) naming a working next step."""
    async def go():
        spawn, calls = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("n")
            await pilot.pause()
            from textual.widgets import Static
            card = app.query_one("#confirm-card", Static)
            assert "hidden" not in card.classes
            card_text = str(card.render())
            assert "new-program.sh" in card_text
            await pilot.press("enter")
            await pilot.pause()
            assert calls == []  # still nothing to spawn

    _run(go())


def test_live_target_enter_attaches_and_never_spawns(tmp_path):
    _seed_target(tmp_path, "a.com")

    async def go():
        spawn, calls = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_always_running)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()

        assert app.selected_apex == "a.com"
        assert app.launched is None
        assert calls == []

    _run(go())


def test_finished_target_enter_attaches_read_only_instead_of_hunt_card(tmp_path):
    """Task 5 fix round 2, Findings 2/4/6: a target that already ran but is
    NOT currently running (`is_running_fn` False, a real `state.json` on
    disk) previously fell through to `_open_hunt_card` on `enter` -- the
    only confirmable action on that card is a brand-new full hunt against a
    live target. `enter` must attach read-only instead, exactly like the
    already-running case; without this fix, `app.launched` would be a hunt
    plan here instead of `None` and no card would ever have opened for the
    operator to even see, since the card path is never reached by this
    assertion -- `app.selected_apex`/`calls` pin the real behavior."""
    _seed_target(tmp_path, "a.com")  # writes state.json; not running

    async def go():
        spawn, calls = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()

        assert app.selected_apex == "a.com"
        assert app.launched is None
        assert calls == []  # never spawns on the attach path

    _run(go())


def test_finished_target_n_still_opens_a_fresh_hunt_card(tmp_path):
    """The companion case: `n` must still reach a launchable hunt card for
    a finished-but-not-running target -- Finding 2's fix narrows `enter`,
    not `n`, which stays the one key that always means "start a new hunt"."""
    _seed_target(tmp_path, "a.com")  # writes state.json + program.txt; not running

    async def go():
        spawn, calls = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("n")
            await pilot.pause()
            from textual.widgets import Static
            card = app.query_one("#confirm-card", Static)
            assert "hidden" not in card.classes
            await pilot.press("enter")
            await pilot.pause()

        assert len(calls) == 1
        assert "a.com" in calls[0]

    _run(go())


def test_never_run_scaffold_is_listed_and_launchable(tmp_path):
    """Finding 7: a scaffolded-but-never-run program (`program.txt` present,
    no `state.json`) was invisible to `scan_targets`/`_rescan` -- the first,
    highest-value hunt on a freshly scoped program had no row to select.
    It must now appear as a row, and `n` on it must open a launchable (not
    refused) hunt card."""
    d = tmp_path / "fresh.com"
    d.mkdir()
    (d / "program.txt").write_text("fresh.com\n", encoding="utf-8")

    async def go():
        spawn, calls = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            from textual.widgets import Static
            list_text = str(app.query_one("#target-list", Static).render())
            assert "fresh.com" in list_text
            await pilot.press("n")
            await pilot.pause()
            card = app.query_one("#confirm-card", Static)
            assert "recusado" not in str(card.render())
            await pilot.press("enter")
            await pilot.pause()

        assert len(calls) == 1
        assert "fresh.com" in calls[0]

    _run(go())


def test_stalled_target_renders_stalled_glyph_without_any_keypress(tmp_path):
    from amaterasu.agent.tui import liveness

    old_ts = "2000-01-01T00:00:00Z"
    _seed_target(tmp_path, "a.com", events=[
        {"type": "session_start", "ts": old_ts, "phase": "hunt"},
        {"type": "tool_run", "ts": old_ts, "phase": "hunt",
         "detail": {"tool": "httpx", "target": "a.com", "exit": 0}},
    ])

    async def go():
        spawn, _ = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_always_running)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            from textual.widgets import Static
            list_text = str(app.query_one("#target-list", Static).render())
            assert liveness.GLYPHS["stalled"] in list_text

    _run(go())


# ---------------------------------------------------------------------------
# Task 8 survivor 2 (re-adjudicated, C6) -- a torn state.json must land in
# `_rows` (not vanish between the readable and never-run lists), and a
# permission-denied target dir must degrade that one apex, never crash
# `_rescan` for the whole screen.
# ---------------------------------------------------------------------------

def test_torn_state_json_target_is_listed_not_hidden_behind_empty_state(tmp_path):
    good = tmp_path / "good.com"
    good.mkdir()
    (good / "program.txt").write_text("good.com\n", encoding="utf-8")
    (good / "state.json").write_text(json.dumps({"phase": "hunt"}), encoding="utf-8")

    torn = tmp_path / "torn.com"
    torn.mkdir()
    (torn / "program.txt").write_text("torn.com\n", encoding="utf-8")
    (torn / "state.json").write_text("{not json", encoding="utf-8")
    (torn / "events.jsonl").write_text("", encoding="utf-8")

    async def go():
        spawn, _ = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            apexes = {str(r.get("apex")) for r in app._rows}
            assert apexes == {"good.com", "torn.com"}
            from textual.widgets import Static
            assert "hidden" in app.query_one("#empty-state", Static).classes

    _run(go())


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores permission bits")
def test_rescan_survives_a_permission_denied_target_dir(tmp_path):
    good = tmp_path / "good.com"
    good.mkdir()
    (good / "state.json").write_text(json.dumps({"phase": "hunt"}), encoding="utf-8")

    locked = tmp_path / "locked.com"
    locked.mkdir()
    os.chmod(locked, 0o000)
    try:
        async def go():
            spawn, _ = _spawn_recorder()
            app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running)
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.pause()  # must not raise
                apexes = {str(r.get("apex")) for r in app._rows}
                assert apexes == {"good.com"}

        _run(go())
    finally:
        os.chmod(locked, 0o700)


def test_term_dumb_renders_full_static_state(tmp_path):
    _seed_target(tmp_path, "a.com")
    _seed_target(tmp_path, "b.com")

    async def go():
        spawn, _ = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running,
                      env={"TERM": "dumb"})
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            from textual.widgets import Static
            list_text = str(app.query_one("#target-list", Static).render())
            assert "a.com" in list_text
            assert "b.com" in list_text

    _run(go())


def test_markup_in_apex_name_does_not_break_render(tmp_path):
    weird = "[bold]x"
    _seed_target(tmp_path, weird)

    async def go():
        spawn, _ = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            from textual.widgets import Static
            list_text = str(app.query_one("#target-list", Static).render())
            assert weird in list_text
            brief_text = str(app.query_one("#brief", Static).render())
            assert weird in brief_text

    _run(go())


# ---------------------------------------------------------------------------
# Task 1 (C5) -- confirm-time `is_running` TOCTOU. The "already running"
# refusal was only ever evaluated at card-OPEN time; a second orchestrator
# could slip in and grab the apex's runlock in the gap between the card
# opening and the operator's `enter`. Two concurrent orchestrators on one
# apex is doubled live attack traffic at a third party plus two writers on
# state.json/events.jsonl -- `_confirm_card` must re-read `is_running_fn`
# immediately before spawning, not trust the plan it built minutes earlier.
# ---------------------------------------------------------------------------

def test_confirm_time_toctou_a_run_that_starts_after_card_open_blocks_the_spawn(tmp_path):
    _seed_target(tmp_path, "a.com")

    async def go():
        spawn, calls = _spawn_recorder()
        box = {"running": False}

        def is_running_fn(_apex_dir):
            return box["running"]

        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=is_running_fn)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("n")
            await pilot.pause()
            from textual.widgets import Static
            card_text = str(app.query_one("#confirm-card", Static).render())
            assert "recusado" not in card_text  # not running yet -- plan is launchable
            # A second launcher (another TUI, another operator, a cron) grabs
            # the runlock in the gap between card-open and this keypress.
            box["running"] = True
            await pilot.press("enter")
            await pilot.pause()
            assert calls == []  # the confirm-time re-check must have refused
            assert app.launched is None
            card = app.query_one("#confirm-card", Static)
            assert "hidden" not in card.classes
            card_text = str(card.render())
            assert "recusado" in card_text
            assert "run in progress" in card_text or "em andamento" in card_text or \
                "already has a run" in card_text

    _run(go())


def test_confirm_time_toctou_does_not_false_positive_when_still_not_running(tmp_path):
    """The re-check must not itself become a second source of refusal --
    when nothing changed between card-open and confirm, the spawn proceeds
    exactly as before (regression guard for the fix above)."""
    _seed_target(tmp_path, "a.com")

    async def go():
        spawn, calls = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("n")
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            assert len(calls) == 1
            assert app.launched is not None

    _run(go())


# ---------------------------------------------------------------------------
# Task 8 survivor 1 -- a `spawn_fn` failure (home.spawn's own log-path
# setup, or `Popen` itself) must not unwind out of `on_key` and kill the
# whole TUI. The card must stay open naming the failure, with exactly one
# spawn attempt, and `launched` must stay `None` (so `__main__.main` never
# attaches a cockpit to a run that never started).
# ---------------------------------------------------------------------------

def test_spawn_fn_raising_oserror_leaves_the_app_alive_card_open_launched_unset(tmp_path):
    _seed_target(tmp_path, "a.com")
    calls: list[list[str]] = []

    def _raising_spawn(argv):
        calls.append(list(argv))
        raise OSError("disk full")

    async def go():
        app = HomeApp(targets_dir=tmp_path, spawn_fn=_raising_spawn, is_running_fn=_never_running)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("n")
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            assert len(calls) == 1  # exactly one spawn attempt
            assert app.launched is None
            assert app.selected_apex is None
            from textual.widgets import Static
            card = app.query_one("#confirm-card", Static)
            assert "hidden" not in card.classes
            card_text = str(card.render())
            assert "disk full" in card_text
            # The app itself is still alive and responsive -- a second
            # escape (first closes the card) then quits cleanly.
            await pilot.press("escape")
            await pilot.pause()
            assert "hidden" in card.classes
            await pilot.press("escape")
            await pilot.pause()

    _run(go())


# ---------------------------------------------------------------------------
# Task 6 -- the brief must not freeze while Home is open. `_rescan` pins
# `now` at mount/`r` time with no timer to refresh it; a run that wedges
# AFTER that scan must still flip to `stalled` with no keypress.
# ---------------------------------------------------------------------------

def test_tick_brief_flips_a_wedged_run_to_stalled_with_no_keypress(tmp_path):
    import amaterasu.agent.runlock as runlock_mod

    d = tmp_path / "a.com"
    d.mkdir()
    (d / "program.txt").write_text("a.com\n", encoding="utf-8")
    (d / "state.json").write_text(json.dumps({"phase": "recon"}), encoding="utf-8")
    pid_path = runlock_mod.write(d, pid=12345)

    box = {"t": 1_793_000_000.0}
    os.utime(pid_path, (box["t"] - 5.0, box["t"] - 5.0))  # fresh anchor at mount

    async def go():
        spawn, _ = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn,
                      is_running_fn=lambda _d: True, clock=lambda: box["t"])
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            assert app._briefs["a.com"].status != "stalled"

            from amaterasu.agent.tui import liveness
            box["t"] += liveness.STARTING_CEILING_S + 30  # wedge, no keypress
            app._tick_brief()
            assert app._briefs["a.com"].status == "stalled"
            from textual.widgets import Static
            list_text = str(app.query_one("#target-list", Static).render())
            assert liveness.GLYPHS["stalled"] in list_text

    _run(go())


def test_tick_brief_is_skipped_while_a_card_is_open(tmp_path):
    """A background tick must not disturb an open confirm card's frozen
    brief pane -- the operator's attention is on the card, not the list."""
    _seed_target(tmp_path, "a.com")

    async def go():
        spawn, _ = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("n")  # open the hunt card
            await pilot.pause()
            briefs_before = dict(app._briefs)
            app._tick_brief()
            assert app._briefs == briefs_before  # untouched

    _run(go())


def test_term_dumb_schedules_no_list_tick_but_still_schedules_a_brief_tick(tmp_path):
    _seed_target(tmp_path, "a.com")

    async def go():
        spawn, _ = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running,
                      env={"TERM": "dumb"})
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            assert app._list_timer is None
            assert app._brief_timer is not None

    _run(go())


def test_motion_enabled_env_schedules_both_ticks(tmp_path):
    _seed_target(tmp_path, "a.com")

    async def go():
        spawn, _ = _spawn_recorder()
        app = HomeApp(targets_dir=tmp_path, spawn_fn=spawn, is_running_fn=_never_running,
                      env={})
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            assert app._list_timer is not None
            assert app._brief_timer is not None

    _run(go())
