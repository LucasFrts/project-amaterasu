"""End-to-end render test: the composed `CockpitApp`, against a realistic
`events.jsonl`, actually shows something.

This is the test class the 2026-10-23 integration-fix pass found missing.
Every test up to this point mounts one widget in isolation against a
synthetic fixture built for that widget alone. No test ever composed the
WHOLE app and rendered it the way `python3 -m amaterasu.agent.tui <apex>`
actually renders it — so six integration defects (empty roster, empty
Activity, a truncated-looking phase strip that was actually a markup bug,
the default `Header`/`Footer` instead of the designed chrome, and a
`StatusBar` pushed off-screen by a missing CSS height) all shipped behind
2709 passing unit tests. See
`.superpowers/sdd/2026-10-23-tui-cockpit-redesign/integration-fix-report.md`.

The fixture (`fixtures/sample_run_events.jsonl`) is small, committed, and
current-shape: `agent_id` + `parent` on `agent_dispatch`, every
`config.PHASES` token via `phase_change`, two hosts, two agents, a
`finding`, a `hunt_verdict`, `llm_call`s with real cost, `reasoning` /
`hypothesis` events, and `heartbeat`s. It intentionally does NOT depend on
`targets/` (gitignored, machine-specific, and 8MB of someone else's real
run) — `CockpitApp(apex, targets_dir=...)` points straight at a `tmp_path`
copy of it instead.

Every timestamp in the fixture is already in the past relative to
"whenever this test runs" (it is a fixed 2026-01-01 log) — the same
condition the real `targets/stripchat.com/events.jsonl` repro was run
against. That is deliberate: it means every test run exercises the
"finished or stale run" path (the controller ruling in the brief) for
free, with no time-mocking required.
"""
from __future__ import annotations

import asyncio
import shutil
from pathlib import Path

import pytest
from textual.widgets import Footer, Header, OptionList, Static

from amaterasu.agent import config
from amaterasu.agent.tui.app import CockpitApp
from amaterasu.agent.tui.widgets.chrome import Chrome
from amaterasu.agent.tui.widgets.roster import Roster
from amaterasu.agent.tui.widgets.statusbar import StatusBar

TIMEOUT = 15
FIXTURE = Path(__file__).parent / "fixtures" / "sample_run_events.jsonl"

# Known English chrome strings this cockpit must never show on screen —
# each one is literally what the default Header/Footer (or an
# un-translated binding) printed before the fix. A plain substring check
# is enough: none of these words have a legitimate Portuguese-screen
# reason to appear (host/tool names in the fixture are plain identifiers,
# not these words).
_ENGLISH_CHROME_STRINGS = (
    "CockpitApp",  # Header's default title
    "Pause", "Resume", "Direct", "Quit", "Thinking", "Findings",
)


def _run(coro):
    return asyncio.run(asyncio.wait_for(coro, timeout=TIMEOUT))


def _seed_from_fixture(tmp_path: Path, apex: str = "e2e-demo") -> Path:
    apex_dir = tmp_path / apex
    apex_dir.mkdir(parents=True, exist_ok=True)
    dest = apex_dir / "events.jsonl"
    shutil.copy(FIXTURE, dest)
    return dest


def test_fixture_is_current_shape():
    """Guards the fixture itself: every agent_dispatch carries agent_id +
    parent, and every config.PHASES token appears via phase_change — if a
    future edit to the fixture drops either, this fails before the real
    assertions below get a chance to pass for the wrong reason."""
    import json
    lines = [json.loads(l) for l in FIXTURE.read_text().splitlines() if l.strip()]
    dispatches = [e for e in lines if e["type"] == "agent_dispatch"]
    assert dispatches, "fixture has no agent_dispatch events"
    for ev in dispatches:
        assert "agent_id" in ev["detail"]
        assert "parent" in ev["detail"]
    phases_seen = {e["detail"]["new"] for e in lines if e["type"] == "phase_change"}
    assert phases_seen == set(config.PHASES), phases_seen ^ set(config.PHASES)


def test_e2e_render_shows_roster_activity_phases_and_portuguese_chrome(tmp_path):
    _seed_from_fixture(tmp_path)

    async def go():
        app = CockpitApp("e2e-demo", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()

            # --- 1. Roster rows present (both hosts, both agents) --------
            roster_text = app.query_one(Roster).render_text()
            assert "alpha.example.com" in roster_text
            assert "beta.example.com" in roster_text
            assert "hunt:alpha:1" in roster_text
            assert "hunt:beta:1" in roster_text

            # --- 2. Activity content rows present ------------------------
            activity_list = app.query_one("#activity-list", OptionList)
            assert activity_list.option_count > 0, "Activity view has no rows"

            # --- 3. Every phase visible in the strip, recon not clipped --
            # Reads the ACTUALLY RENDERED line off the mounted `Static`
            # (`render_line`, same as the real compositor would draw),
            # never `chrome.render_phase_strip()` directly — that pure
            # function is markup-blind by construction (it just formats a
            # string) and would pass even with the escaping fix reverted,
            # since the bug only triggers inside `Static.update()`'s own
            # markup parsing. Tokenized, not a bare substring check:
            # "hunt" is a substring of "auth_hunt", so a naive
            # `"hunt" in strip` would still pass even if the markup bug ate
            # the standalone "hunt" token (which it did, the first two
            # times this test was written — see the mutation-check notes
            # in the integration-fix report).
            chrome = app.query_one(Chrome)
            rendered_strip = chrome.query_one("#phase-strip", Static).render_line(0).text
            tokens = [t.strip("[]") for t in rendered_strip.split("  ") if t]
            assert tokens == list(config.PHASES), (tokens, config.PHASES)

            # --- 4. No default Header/Footer; no English chrome strings -
            assert not app.query(Header), "default Header must not be mounted"
            assert not app.query(Footer), "default Footer must not be mounted"

            screen_text = "\n".join((
                roster_text,
                app.query_one("#meta-line", Static).render().plain
                if hasattr(app.query_one("#meta-line", Static).render(), "plain")
                else str(app.query_one("#meta-line", Static).render()),
                str(chrome.query_one("#phase-strip", Static).render()),
                str(chrome.query_one("#thinking-banner", Static).render()),
                str(chrome.query_one("#stale-banner", Static).render()),
                app.query_one(StatusBar).render_text(),
            ))
            for bad in _ENGLISH_CHROME_STRINGS:
                assert bad not in screen_text, f"English chrome string leaked: {bad!r}"

            # --- 5. StatusBar actually renders (not blank, on screen) ----
            bar = app.query_one(StatusBar)
            bar_text = bar.render_text()
            assert bar_text.strip(), "StatusBar rendered blank"
            assert bar.region.y + bar.region.height <= app.size.height, (
                "StatusBar region falls outside the visible screen")
            assert any(h in bar_text for h in ("pausa", "retoma", "sai"))

            # --- 6. Chrome meta line carries apex/cost/findings ----------
            meta_text = str(chrome.query_one("#meta-line", Static).render())
            assert "e2e-demo" in meta_text
            assert "achados" in meta_text

            # --- Controller ruling: a stale run says so on screen, names h
            stale_text = str(chrome.query_one("#stale-banner", Static).render())
            assert "h" in stale_text  # the action key is named somewhere in the line
            assert "histórico" in stale_text.lower()

    _run(go())


def test_e2e_live_run_hides_the_stale_banner(tmp_path):
    """The flip side of the controller ruling: a genuinely live run (an
    entity with a very recent `last_event_ts`) must NOT show the stale
    banner — it would be noise on top of the spinner that already says
    the same thing. Forces liveness the same way `test_shell.py`'s G1
    test does (real time, not fixture time) rather than waiting on a
    real clock."""
    import time as _time
    _seed_from_fixture(tmp_path, apex="e2e-live")

    async def go():
        app = CockpitApp("e2e-live", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            app.state.hosts["alpha.example.com"].last_event_ts = _time.time()
            app._refresh_chrome()
            await pilot.pause()
            chrome = app.query_one(Chrome)
            stale_banner = chrome.query_one("#stale-banner", Static)
            assert "hidden" in stale_banner.classes

    _run(go())
