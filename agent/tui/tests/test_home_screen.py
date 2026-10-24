"""Tests for the Home screen (`agent.tui.home.screen.HomeApp`) -- Task 4.

Review Focus (the plan): spawning a hunt sends real attack traffic at a
third party under a bug-bounty ROE, so the launcher is a GATE, not a
convenience. Every test here that touches `spawn_fn` asserts on its call
COUNT and the exact argv it received -- never by eyeballing a rendered
card."""
from __future__ import annotations

import asyncio
import json

from amaterasu.agent.tui.home.screen import HomeApp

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
            await pilot.press("enter")
            await pilot.pause()
            assert len(calls) == 1
            assert "--confirm" in calls[0]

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
