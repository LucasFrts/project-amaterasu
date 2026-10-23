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
            # No session_end in this fixture, so this is INFERRED-ended,
            # and the banner must say so rather than claim certainty.
            assert "sem marcador de fim" in stale_text

            # --- 2026-10-23 follow-up #1: the banner and the roster/status
            # bar must not contradict each other. The fixture's every
            # timestamp is months old relative to "now" (see module
            # docstring), so this run DOES read as ended -- the banner says
            # so, and NOTHING in the roster or status bar may say
            # "stalled"/"travado" at the same time (no agent is sitting
            # there failing to make progress; there is no agent at all).
            assert "■" not in roster_text, "stalled glyph on an ended run"
            assert "parado" not in roster_text, "'stalled' context on an ended run"
            assert app.query_one(Roster).stalled_count == 0
            assert "travado" not in bar_text, "status bar reports stalled on an ended run"

            # --- 2026-10-23 follow-up #2: duration is bounded, never a
            # raw, unreadable number of minutes (the real repro showed
            # "parado 147320m" -- 102 days expressed in minutes). This
            # fixture's own span is only ~63 minutes, so this integration
            # check is a weak backstop by construction -- it would NOT
            # catch the bug on its own (confirmed: reverting
            # `liveness.format_duration` to the old unbounded formatter
            # still passes this fixture's "<1000" check, since 63m is a
            # small number). The real, mutation-verified coverage for this
            # fix is unit-level: `test_liveness.py`'s
            # `test_format_duration_*` family exercises the actual
            # 102-day magnitude directly and fails 4/5 on the same revert.
            assert "duração: " in meta_text
            import re as _re
            for run in _re.findall(r"\d+", meta_text.split("duração: ")[1].split("•")[0]):
                assert int(run) < 1000, f"unbounded-looking number in meta line: {run!r}"

    _run(go())


_REASONING_STALL_LANGUAGE = ("■", "travou", "travad", "parado", "não fala nada")


async def _reasoning_text_in_every_mode(app, pilot) -> dict[str, str]:
    """Switch to the Reasoning view with `6` and read the rows it actually
    shows in each of its three real modes (`t` cycles tree -> lanes ->
    narrative). Fails loudly if a mode renders nothing, so "no stall
    language" can never pass vacuously on an empty view."""
    from amaterasu.agent.tui.views.reasoning import ReasoningView
    await pilot.press("6")
    await pilot.pause()
    view = app.query_one("#reasoning-view", ReasoningView)
    out = {}
    for _ in range(3):
        app._refresh_reasoning()
        await pilot.pause()
        rows = view.visible_rows()
        assert rows, f"Reasoning view rendered no rows in mode {view.mode!r}"
        out[view.mode] = "\n".join(m for _nid, m in rows)
        await pilot.press("t")
        await pilot.pause()
    assert set(out) == {"tree", "lanes", "narrative"}, set(out)
    return out


def test_e2e_ended_run_reads_ended_in_every_view_not_just_the_roster(tmp_path):
    """The cockpit must not disagree with itself across views: the roster
    says the run is over, so pressing `6` must not show `■`/stall language
    for the same agents, in ANY Reasoning mode."""
    _seed_from_fixture(tmp_path, apex="e2e-views")

    async def go():
        app = CockpitApp("e2e-views", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()
            assert app._run_end_evidence() == "inferred"
            texts = await _reasoning_text_in_every_mode(app, pilot)
            for mode, text in texts.items():
                for bad in _REASONING_STALL_LANGUAGE:
                    assert bad not in text, f"{bad!r} in Reasoning/{mode} of an ended run"
            # ...and narration says what it is: past tense, inferred.
            assert "inferência" in texts["narrative"]

    _run(go())


def test_e2e_live_run_still_shows_stalls_in_reasoning(tmp_path):
    """Control for the test above: with the run NOT ended, the same view
    must still raise the alarm -- otherwise the ended-run assertions could
    be passing only because the view never shows stalls at all."""
    import time as _time
    _seed_from_fixture(tmp_path, apex="e2e-views-live")

    async def go():
        app = CockpitApp("e2e-views-live", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            app.state.hosts["alpha.example.com"].last_event_ts = _time.time()
            assert app._run_end_evidence() is None
            # Reasoning derives liveness from the events' own timestamps
            # (fixed in 2026-01), so with run_ended False they read stalled.
            from amaterasu.agent.tui.views.reasoning import ReasoningView
            await pilot.press("6")
            await pilot.pause()
            view = app.query_one("#reasoning-view", ReasoningView)
            app._refresh_reasoning()
            await pilot.pause()
            assert any("■" in m for _nid, m in view.visible_rows())

    _run(go())


def test_e2e_recorded_session_end_is_known_and_beats_recent_activity(tmp_path):
    """Known-ended beats inferred-ended: a `session_end` marker means
    ended even when some timestamp is recent (no silence needed), and the
    banner says the end is RECORDED, not guessed."""
    import json
    import time as _time
    dest = _seed_from_fixture(tmp_path, apex="e2e-known")
    with dest.open("a") as f:
        f.write(json.dumps({"type": "session_end", "ts": "2026-01-01T01:04:00Z",
                            "detail": {"reason": "complete", "unhunted": 0}}) + "\n")

    async def go():
        app = CockpitApp("e2e-known", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            app.state.hosts["alpha.example.com"].last_event_ts = _time.time()
            assert app._run_end_evidence() == "known"
            app._refresh_chrome()
            app._refresh_roster()
            await pilot.pause()
            banner = str(app.query_one(Chrome).query_one("#stale-banner", Static).render())
            assert "fim de sessão registrado" in banner
            assert "sem marcador de fim" not in banner
            assert app.query_one(Roster).stalled_count == 0
            texts = await _reasoning_text_in_every_mode(app, pilot)
            assert "registrado" in texts["narrative"]
            assert "inferência" not in texts["narrative"]

    _run(go())


def test_e2e_long_hostname_truncates_not_wraps(tmp_path):
    """2026-10-23 follow-up #3: a host id too long for the roster column
    must be truncated with "…", never wrapped onto a second physical
    line (the real repro split a hostname mid-word, with its "parado ..."
    context landing on the line below, reading like two separate rows).

    Seeds a deliberately long hostname (longer than any realistic roster
    column at common terminal widths) rather than relying on the
    fixture's own short example.com names."""
    import json
    apex_dir = tmp_path / "e2e-longname"
    apex_dir.mkdir(parents=True, exist_ok=True)
    long_host = "a-genuinely-very-long-subdomain-name.example.com"
    (apex_dir / "events.jsonl").write_text(
        json.dumps({"type": "session_start", "ts": "2026-01-01T00:00:00Z", "phase": "hunt"})
        + "\n"
        + json.dumps({
            "type": "tool_run", "ts": "2026-01-01T00:00:01Z", "host": long_host,
            "phase": "hunt", "detail": {"tool": "httpx", "target": long_host},
        })
        + "\n"
    )

    async def go():
        app = CockpitApp("e2e-longname", targets_dir=tmp_path)
        async with app.run_test(size=(80, 24)) as pilot:
            for _ in range(3):
                await pilot.pause()
            roster = app.query_one(Roster)
            # The LOGICAL content stays whole -- other consumers (the
            # narrow-breakpoint overlay, this very assertion) must still
            # be able to read the full id, never a Python-side-clipped one.
            assert long_host in roster.render_text()

            # The ACTUALLY RENDERED line (what the operator sees) must fit
            # in one physical row and never contain the host split with a
            # trailing fragment on its own -- read every rendered line off
            # the mounted Static directly, the same way the phase-strip
            # markup mutation check does, rather than the logical string.
            body = roster.query_one("#roster-body", Static)
            # size.height is the number of ROWS textual actually lays the
            # content into; a wrap would show as MORE rows than there are
            # logical lines in `render_text()`.
            logical_lines = len(roster.render_text().split("\n"))
            assert body.size.height <= logical_lines, (
                "roster wrapped onto extra physical lines", body.size.height, logical_lines)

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
