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
from textual.widgets import ContentSwitcher, Footer, Header, Input, OptionList, Static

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


def test_e2e_known_end_overrides_a_fresh_open_llm_call(tmp_path):
    """The gap the first known-end test missed: a recorded `session_end`
    needs no silence, so an entity with a RECENT timestamp AND an open LLM
    call used to keep rendering `thinking` (glyph, "pensando", running
    spinner) under a banner saying the run was over. Forces exactly that
    state, then checks every surface that renders liveness."""
    import json
    import time as _time
    dest = _seed_from_fixture(tmp_path, apex="e2e-known-think")
    with dest.open("a") as f:
        f.write(json.dumps({"type": "session_end", "ts": "2026-01-01T01:04:00Z",
                            "detail": {"reason": "complete"}}) + "\n")

    async def go():
        from textual.widgets import DataTable, LoadingIndicator
        from amaterasu.agent.tui.liveness import GLYPHS
        app = CockpitApp("e2e-known-think", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            for store in (app.state.hosts, app.state.agents):
                for ent in store.values():
                    ent.last_event_ts = _time.time()
                    ent.open_llm_call = True
            assert app._run_end_evidence() == "known"
            app._apply_poll_result([], [])
            app.action_show_view("hosts-view")
            await pilot.pause()

            roster_text = app.query_one(Roster).render_text()
            assert GLYPHS["thinking"] not in roster_text
            assert "pensando" not in roster_text
            assert not app.query_one("#spinner", LoadingIndicator).display, (
                "spinner running on an ended run")
            table = app.query_one("#hosts-view", DataTable)
            cells = [table.get_row_at(i)[2] for i in range(table.row_count)]
            # A host that finished on its own (verdict) is legitimately
            # "inativo"; what must never appear is any live/alarm label.
            assert cells and "encerrado" in cells, cells
            assert not ({"ativo", "pensando", "iniciando", "travado"} & set(cells)), cells

    _run(go())


def test_e2e_hosts_table_speaks_portuguese(tmp_path):
    """No raw English liveness token ("stalled"/"inactive"/...) in the
    Hosts table, in a live run or an ended one."""
    import time as _time
    _seed_from_fixture(tmp_path, apex="e2e-hosts-pt")

    async def go():
        from textual.widgets import DataTable
        from amaterasu.agent.tui.liveness import STATUS_LABELS
        app = CockpitApp("e2e-hosts-pt", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            app.action_show_view("hosts-view")
            table = app.query_one("#hosts-view", DataTable)
            english = {"active", "thinking", "starting", "stalled", "inactive"}
            seen = set()
            for live in (False, True):
                if live:
                    app.state.hosts["alpha.example.com"].last_event_ts = _time.time() - 500
                app._refresh_hosts()
                for i in range(table.row_count):
                    seen.add(table.get_row_at(i)[2])
            assert not (seen & english), seen
            assert seen <= set(STATUS_LABELS.values()) | {"encerrado"}, seen
            headers = [str(c.label) for c in table.columns.values()]
            assert not ({"phase", "health"} & set(headers)), headers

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


def test_e2e_enter_on_tree_row_opens_the_leads_decision_chain(tmp_path):
    """Task 11, spec §6.2 (c): `enter` on a tree row now opens that agent's
    LEAD's decision chain, not just the raw event -- proven end-to-end
    against the real composed app (the test class whose absence let a
    blank screen pass 2709 unit tests, per the integration-fix report).

    `hunt:beta:1` in the fixture owns the one `hunt_verdict` that carries a
    `lead_key` ("beta.example.com:idor:orders") -- selecting its tree row
    and pressing enter must land on a rendered chain naming that lead and
    its veredicto, not a raw JSON dump."""
    _seed_from_fixture(tmp_path, apex="e2e-chain")

    async def go():
        from amaterasu.agent.tui.views.reasoning import ReasoningView
        app = CockpitApp("e2e-chain", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()
            await pilot.press("6")
            await pilot.pause()
            view = app.query_one("#reasoning-view", ReasoningView)
            assert view.mode == "tree"
            rows = view.visible_rows()
            idx = next(i for i, (nid, _m) in enumerate(rows) if nid == "hunt:beta:1")
            option_list = app.query_one("#reasoning-list", OptionList)
            option_list.highlighted = idx
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()

            assert app.query_one("#views", ContentSwitcher).current == "chain-view"
            body = str(app.query_one("#chain-body", Static).render())
            assert "beta.example.com:idor:orders" in body
            assert "veredicto" in body
            # the chain renders prose, not a raw JSON dump of the event --
            # this is the behavior swap this task makes.
            assert '"type"' not in body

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


def test_e2e_findings_view_shows_gate_state_and_popup_opens(tmp_path):
    """Task 12 wiring proof: the fixture's real `finding` events (two
    gate-passed, one unconfirmed candidate appended for this test) reach
    the rendered `FindingsView` -- not just `aggregate.RunState.findings`
    in isolation -- and opening one row's detail actually dims the list
    and shows the popup on screen, through the real app, not the view
    tested standalone (see `test_view_findings.py` for that half)."""
    _seed_from_fixture(tmp_path, apex="e2e-findings")

    async def go():
        from amaterasu.agent.tui.views.findings import FindingsView

        app = CockpitApp("e2e-findings", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()
            await pilot.press("3")
            await pilot.pause()
            assert app.query_one("#views", ContentSwitcher).current == "findings-view"

            view = app.query_one("#findings-view", FindingsView)
            rows = view.rows()
            assert len(rows) == 3, "all three fixture findings must reach the view"
            texts = [r.text for r in rows]
            assert any("7Q aprovado" in t for t in texts), "no confirmed finding rendered"
            assert any("candidato" in t for t in texts), "no candidate finding rendered"
            # The distinction is unmissable in more than text: style+glyph
            # also differ between a gate-passed row and a candidate row.
            passed_row = next(r for r in rows if r.gate_passed)
            candidate_row = next(r for r in rows if not r.gate_passed)
            assert passed_row.badge_style != candidate_row.badge_style
            assert passed_row.badge_glyph != candidate_row.badge_glyph

            option_list = app.query_one("#findings-list", OptionList)
            await pilot.pause()
            option_list.highlighted = 0
            await pilot.press("enter")
            await pilot.pause()

            assert view.popup_open is True
            assert view.list_dimmed is True
            assert "dimmed" in option_list.classes
            popup = app.query_one("#findings-popup", Static)
            assert "hidden" not in popup.classes
            popup_text = str(popup.render())
            # Whichever row `enter` opened, its popup must state SOME gate
            # label -- "7Q" is the one substring guaranteed present either
            # way (aprovado or candidato), so this assertion holds
            # regardless of which row index 0 happens to be after render.
            assert "7Q" in popup_text

            await pilot.press("escape")
            await pilot.pause()
            assert view.popup_open is False
            assert "dimmed" not in option_list.classes
            assert "hidden" in app.query_one("#findings-popup", Static).classes
            # One `esc` only ever closes ONE layer -- the app must still be
            # running (closing the popup must not also have quit it).
            assert app.is_running

    _run(go())


def test_e2e_leads_view_shows_the_fixtures_real_verdict(tmp_path):
    """Task 13 wiring proof: the fixture's real `hunt_verdict` event (lead
    `beta.example.com:idor:orders`, `outcome: confirmed`) reaches the
    rendered `LeadsView` through the real app's poll/fold path -- not just
    `LeadsView.rows()` exercised in isolation (see `test_view_leads.py` for
    that half)."""
    _seed_from_fixture(tmp_path, apex="e2e-leads")

    async def go():
        from amaterasu.agent.tui.views.leads import LeadsView

        app = CockpitApp("e2e-leads", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()
            await pilot.press("7")
            await pilot.pause()
            assert app.query_one("#views", ContentSwitcher).current == "leads-view"

            view = app.query_one("#leads-view", LeadsView)
            rows = view.rows()
            assert len(rows) == 1, "the fixture's one hunt_verdict must reach the view"
            row = rows[0]
            assert row.lead_key == "beta.example.com:idor:orders"
            assert row.outcome == "confirmado"
            assert row.style == "lead_confirmed"

            option_list = app.query_one("#leads-list", OptionList)
            assert option_list.option_count == 1

    _run(go())


def _append_events(dest: Path, events: list[dict]) -> None:
    import json as _json
    with dest.open("a", encoding="utf-8") as f:
        for ev in events:
            f.write(_json.dumps(ev) + "\n")


def _now_ts() -> str:
    """A `ts` the aggregator reads as "right now" -- unlike the fixture's
    own fixed 2026-01-01 timestamps (deliberately always stale, per this
    module's own docstring), a test exercising a LIVE-run behavior (the
    credentials modal's `c` binding must respect `run_ended`, which is
    computed off real wall-clock elapsed time) needs at least one
    host-carrying event with a timestamp `_run_end_evidence`'s silence
    heuristic reads as current."""
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_e2e_c_does_nothing_without_an_actionable_alarm(tmp_path):
    """`c` must not be a live binding at all on the plain fixture -- no
    `human_needed` event in it, so `check_action` must refuse it (a
    mutation check forcing this gate to always return `True` caught this
    assertion exactly: the modal opened on a run with nothing to
    respond to)."""
    _seed_from_fixture(tmp_path, apex="e2e-no-cred-alarm")

    async def go():
        app = CockpitApp("e2e-no-cred-alarm", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()
            await pilot.press("c")
            await pilot.pause()
            assert "hidden" in app.query_one("#cred-modal").classes

    _run(go())


def test_e2e_non_credentials_critical_human_needed_does_not_open_credentials_modal(tmp_path):
    """Task 6 round-1 review finding 1 (+ Task 8 round 2): a critical
    `human_needed` whose `reason` the credentials modal is NOT a remedy for
    -- `mcp_bridge.py`'s `arsenal_mcp_required_but_absent` ("check the
    arsenal MCP server spawn") AND `provider.py`'s `mcp_bridge_unavailable`
    ("check mcp_config"), the second non-credentials critical, shipped by
    Task 6's own round-2 fix without this e2e case covered -- must NOT
    auto-open the modal (`app.py`'s `_maybe_open_human_needed_modal`) and
    must NOT make `c` a live binding (`health.py`'s `_build_humano`
    action_key), even though `severity` is identical to the
    credentials-answerable case. Before the fix, gating was on
    `severity != "critical"` alone, so either alarm wrongly opened the
    username/password form.

    Both reasons are exercised inside this ONE running app (append a second
    event, re-pause, re-assert) rather than a second `app.run_test()` --
    this suite already flakes against its 15s timeout under xdist, so a
    second full render is avoided; the per-reason detail is instead pinned
    cheaply via `health.py`'s builder in
    `test_view_health.py::test_critical_but_non_credentials_human_needed_has_no_action_key`."""
    dest = _seed_from_fixture(tmp_path, apex="e2e-arsenal-alarm")
    now = _now_ts()
    _append_events(dest, [
        {"type": "tool_run", "ts": now, "host": "alpha.example.com",
         "phase": "hunt", "detail": {"tool": "httpx", "duration_ms": 10}},
        {"type": "human_needed", "ts": now,
         "detail": {"reason": "arsenal_mcp_required_but_absent",
                     "severity": "critical",
                     "action": "check arsenal MCP server spawn"}},
    ])

    async def go():
        from amaterasu.agent.tui.views.health import HealthView
        app = CockpitApp("e2e-arsenal-alarm", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()
            assert "hidden" in app.query_one("#cred-modal").classes, (
                "a non-credentials critical must not auto-open the credentials modal")
            assert not app.check_action("open_credentials_modal", ())

            await pilot.press("8")
            await pilot.pause()
            view = app.query_one("#health-view", HealthView)
            sections = {s.name: s for s in view.sections(app.state, run_ended=False)}
            assert "arsenal_mcp_required_but_absent" in sections["humano"].text
            # Still renders as a critical Health line (not demoted/hidden) --
            # just without the credentials-modal action.
            assert sections["humano"].action_key is None
            assert '"c"' not in sections["humano"].text

            await pilot.press("c")
            await pilot.pause()
            assert "hidden" in app.query_one("#cred-modal").classes

            # Second reason (Task 8), same running app, no second render:
            # a NEWLY-tailed mcp_bridge_unavailable record must also not
            # auto-open the modal, and must also render without a 'c' hint.
            _append_events(dest, [
                {"type": "human_needed", "ts": _now_ts(),
                 "detail": {"reason": "mcp_bridge_unavailable",
                            "severity": "critical",
                            "action": "check mcp_config"}},
            ])
            # A bare `pilot.pause()` processes pending messages, not real
            # wall time -- the new record is only picked up once `_poll`'s
            # own `set_interval(POLL_INTERVAL, ...)` timer actually fires,
            # so this waits past one real interval instead of guessing at
            # a message-queue-drain count.
            from amaterasu.agent.tui.app import POLL_INTERVAL
            await pilot.pause(POLL_INTERVAL + 0.2)
            assert "hidden" in app.query_one("#cred-modal").classes, (
                "mcp_bridge_unavailable must not auto-open the credentials modal either")
            assert not app.check_action("open_credentials_modal", ())
            sections = {s.name: s for s in view.sections(app.state, run_ended=False)}
            assert "mcp_bridge_unavailable" in sections["humano"].text
            assert sections["humano"].action_key is None
            assert '"c"' not in sections["humano"].text
            assert "hidden" in app.query_one("#cred-modal").classes

    _run(go())


def test_e2e_health_view_renders_real_events_in_every_section(tmp_path):
    """Task 14 wiring proof: real `policy_deny`/`tool_degraded`/
    `loop_detected`/`human_needed` events, folded through the real app's
    poll/fold path (not `HealthView.sections()` exercised in isolation --
    see `test_view_health.py` for that half), reach the rendered sections
    in their fixed order, and the critical `human_needed` makes `c` a
    live binding (`check_action`)."""
    dest = _seed_from_fixture(tmp_path, apex="e2e-health")
    now = _now_ts()
    _append_events(dest, [
        {"type": "policy_deny", "ts": now, "host": "alpha.example.com",
         "phase": "hunt", "detail": {"tool": "sqlmap", "category": "aggressive"}},
        {"type": "tool_degraded", "ts": now, "host": "alpha.example.com",
         "phase": "hunt", "detail": {"tool": "nuclei", "reason": "empty_output",
                                      "disabled_for_run": True}},
        # A recent, host-carrying `ts` on at least one of these appended
        # events is what keeps `_run_ended()` reading this as a LIVE run
        # (the fixture's OWN events are all fixed 2026-01-01, deliberately
        # always stale -- see the module docstring) -- otherwise the
        # critical `human_needed` below would correctly, per spec, never
        # become actionable ("respect run_ended: nothing may read as a
        # live alarm on a finished run" -- confirmed hitting this exact
        # branch while first writing this test, with a plain KeyError-free
        # but `action_key is None` failure).
        {"type": "loop_detected", "ts": now, "host": "alpha.example.com",
         "phase": "hunt", "detail": {"reason": "consecutive_no_progress", "consecutive": 5,
                                      "phase": "hunt", "host": "alpha.example.com"}},
        # No `host` key -- neither real `human_needed` emit site
        # (`session_refresh.py:77`, `orchestrator.py:2362`) sets one; see
        # `aggregate.py`'s `_touch`, which would otherwise overwrite this
        # host's liveness `phase` with the non-canonical "session_refresh"
        # token and make `compute_status` raise `KeyError` on
        # `PHASE_THRESHOLDS` (by design -- that module's own docstring:
        # "a phase added ... with no matching entry here must fail
        # LOUDLY"). Matching the real shape exactly is what keeps this
        # fixture honest, not a workaround.
        {"type": "human_needed", "ts": now,
         "phase": "session_refresh",
         "detail": {"reason": "token_dead", "severity": "critical",
                     "action": "run: browser.py up <apex> --login, resolve CAPTCHA/2FA"}},
    ])

    async def go():
        from amaterasu.agent.tui.views.health import HealthView
        app = CockpitApp("e2e-health", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()

            # Task 18: a critical human_needed now opens the credentials
            # modal AUTOMATICALLY the moment it is folded, rather than
            # waiting for the operator to notice and press `c` -- close it
            # here so the rest of this test's own manual-open/close
            # exercise (further down) still proves `c`/`esc` work on their
            # own merits, undisturbed by the auto-open this fixture's
            # appended critical alarm now also triggers.
            assert "hidden" not in app.query_one("#cred-modal").classes, (
                "critical human_needed must auto-open the credentials modal")
            await pilot.press("escape")
            await pilot.pause()
            assert "hidden" in app.query_one("#cred-modal").classes

            await pilot.press("8")
            await pilot.pause()
            assert app.query_one("#views", ContentSwitcher).current == "health-view"

            view = app.query_one("#health-view", HealthView)
            sections = {s.name: s for s in view.sections(app.state, run_ended=False)}
            assert "sqlmap" in sections["portoes"].text and "aggressive" in sections["portoes"].text
            assert "desabilitada" in sections["ferramentas"].text
            assert "consecutive_no_progress" in sections["loops"].text
            assert "token_dead" in sections["humano"].text
            assert sections["humano"].action_key == "c"

            # The actual MOUNTED widget text, not just the pure data path --
            # proof the real poll/fold wiring, not just sections(), feeds
            # the screen (the defect four prior tasks shipped on this
            # branch: a view nothing fed, caught only in review).
            body = str(app.query_one("#health-portoes", Static).render())
            assert "sqlmap" in body

            assert app.check_action("open_credentials_modal", ()) is True

            await pilot.press("c")
            await pilot.pause()
            assert "hidden" not in app.query_one("#cred-modal").classes

            await pilot.press("escape")
            await pilot.pause()
            assert "hidden" in app.query_one("#cred-modal").classes
            # One `esc` only ever closes ONE layer.
            assert app.is_running

    _run(go())


def test_e2e_credentials_modal_submit_writes_through_dashboard_contract_not_telemetry(tmp_path):
    """The modal's `submit()` must persist through the exact same
    `credentials.normalize -> validate -> save` path
    `dashboard/backend/main.py`'s `PUT /credentials` uses -- and the typed
    values must never land in `events.jsonl` or in any rendered row."""
    dest = _seed_from_fixture(tmp_path, apex="e2e-cred-submit")
    now = _now_ts()
    _append_events(dest, [
        # Keeps this a LIVE run in `_run_ended()`'s silence heuristic --
        # see the matching comment in
        # `test_e2e_health_view_renders_real_events_in_every_section`.
        {"type": "tool_run", "ts": now, "host": "alpha.example.com",
         "phase": "hunt", "detail": {"tool": "httpx", "duration_ms": 10}},
        # No `host` key -- see the matching comment in that same test.
        {"type": "human_needed", "ts": now,
         "phase": "session_refresh",
         "detail": {"reason": "token_dead", "severity": "critical",
                     "action": "relogin"}},
    ])
    events_size_before = dest.stat().st_size

    async def go():
        from amaterasu.agent import credentials as credentials_mod
        app = CockpitApp("e2e-cred-submit", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()
            await pilot.press("c")
            await pilot.pause()
            app.query_one("#cred-A-username", Input).value = "zzz_secret_userA"
            app.query_one("#cred-A-password", Input).value = "zzz_secret_pwA"
            app.query_one("#cred-B-username", Input).value = "zzz_secret_userB"
            app.query_one("#cred-B-password", Input).value = "zzz_secret_pwB"
            app.query_one("#cred-B-password", Input).focus()
            await pilot.press("enter")
            await pilot.pause()

            assert "hidden" in app.query_one("#cred-modal").classes, "closes on success"
            store = credentials_mod.load(app.apex_dir)
            assert store["users"][0]["username"] == "zzz_secret_userA"
            assert store["users"][1]["username"] == "zzz_secret_userB"

            # Not telemetry: the event log gained NOTHING from this submit.
            assert dest.stat().st_size == events_size_before

            # Not in any rendered row: walk every Health section's text.
            await pilot.press("8")
            await pilot.pause()
            from amaterasu.agent.tui.views.health import HealthView
            view = app.query_one("#health-view", HealthView)
            for s in view.sections(app.state, run_ended=False):
                assert "zzz_secret" not in s.text

    _run(go())


def test_e2e_health_humano_reachable_on_short_terminal_with_every_section_full(tmp_path):
    """Review fix: 8 fixed sections can collectively overflow a short
    terminal and `humano` is LAST (the only actionable one). The view must
    scroll, and scrolling to the end must bring `humano` on screen."""
    dest = _seed_from_fixture(tmp_path, apex="e2e-health-short")
    now = _now_ts()
    evs = []
    for i in range(6):
        evs += [
            {"type": "policy_deny", "ts": now, "host": "alpha.example.com", "phase": "hunt",
             "detail": {"tool": f"tool{i}", "category": "aggressive"}},
            {"type": "tool_degraded", "ts": now, "host": "alpha.example.com", "phase": "hunt",
             "detail": {"tool": f"degr{i}", "reason": "empty_output", "disabled_for_run": True}},
            {"type": "loop_detected", "ts": now, "host": "alpha.example.com", "phase": "hunt",
             "detail": {"reason": "consecutive_no_progress", "consecutive": 5 + i,
                         "phase": "hunt", "host": "alpha.example.com"}},
            {"type": "mcp_retry", "ts": now,
             "detail": {"server": f"srv{i}", "tool": "t", "attempt": 1, "reason": "x"}},
            {"type": "host_abandoned", "ts": now,
             "detail": {"host": f"dead{i}.example.com", "reason": "no_signal"}},
        ]
    evs.append({"type": "human_needed", "ts": now, "phase": "session_refresh",
                "detail": {"reason": "token_dead", "severity": "critical", "action": "relogin"}})
    _append_events(dest, evs)

    async def go():
        from textual.containers import VerticalScroll
        app = CockpitApp("e2e-health-short", targets_dir=tmp_path)
        async with app.run_test(size=(100, 14)) as pilot:
            for _ in range(3):
                await pilot.pause()

            # Task 18: the critical human_needed appended above now opens
            # the credentials modal automatically -- close it first so `8`
            # actually reaches the view-switch binding instead of being
            # typed into the modal's (focused) input field.
            await pilot.press("escape")
            await pilot.pause()
            assert "hidden" in app.query_one("#cred-modal").classes

            await pilot.press("8")
            await pilot.pause()
            scroll = app.query_one("#health-scroll", VerticalScroll)
            assert scroll.max_scroll_y > 0, "content must overflow a 14-row terminal"
            scroll.scroll_end(animate=False)
            await pilot.pause()
            await pilot.pause()
            humano = app.query_one("#health-humano", Static)
            sr = scroll.region
            assert humano.region.height > 0
            assert sr.y <= humano.region.y and humano.region.bottom <= sr.bottom, (
                "humano must be inside the scroller's visible window after scroll_end")

    _run(go())


def test_e2e_health_view_survives_a_framework_paint_with_leftover_height():
    """Review fix: `HealthView` must not shadow Textual's zero-arg
    `Widget._render()`. Mounted as a Screen's sole child with 1fr height the
    compositor calls it with no argument."""
    from textual.app import App
    from amaterasu.agent.tui.views.health import HealthView

    class Solo(App):
        def compose(self):
            yield HealthView(id="h")

    async def go():
        app = Solo()
        async with app.run_test(size=(80, 30)) as pilot:
            await pilot.pause()
            await pilot.pause()
            assert app.is_running

    _run(go())


def test_e2e_cost_view_shows_real_run_cost_not_wrong_count(tmp_path):
    """Task 15 wiring proof: the composed app, fed the real fixture, shows
    the Cost view's fixed `llm calls` count from `RunState.cost.llm_calls`
    -- not `len(cost.top_calls)`, the old bug (`app.py:238`'s pre-fix
    `_refresh_cost`). The fixture alone has only 2 `llm_call` events, which
    would make `llm_calls` and `len(top_calls)` COINCIDE (both 2) -- a
    mutation check confirmed this: reverting to `len(cost.top_calls)`
    against the bare fixture still passed. 11 more `llm_call` events are
    appended below so the real total (13) diverges from the capped top-10
    slice `top_calls` caps at (10), which is the only way this test can
    actually fail on that revert rather than pass for the wrong reason."""
    import json
    dest = _seed_from_fixture(tmp_path, apex="e2e-cost-count")
    with dest.open("a") as f:
        for i in range(11):
            f.write(json.dumps({
                "type": "llm_call", "ts": f"2026-01-01T01:02:{i:02d}Z",
                "host": "alpha.example.com", "agent_id": "hunt:alpha:1", "phase": "hunt",
                "detail": {"call_id": f"extra{i}", "cost_usd": 0.01, "input_tokens": 10,
                           "output_tokens": 5, "num_turns": 1},
            }) + "\n")

    async def go():
        app = CockpitApp("e2e-cost-count", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            app.action_show_view("cost-view")
            await pilot.pause()
            from amaterasu.agent.tui.views.cost import CostView
            view = app.query_one("#cost-view", CostView)
            text = view.render_text()
            assert app.state.cost.llm_calls == 13
            assert len(app.state.cost.top_calls) == 10
            # Anchored to the label, not a bare substring -- a bare "13"
            # also appears elsewhere in this view (the per-phase breakdown
            # legitimately says "13 chamadas" too), which is exactly the
            # "mutation check passes for the wrong reason" trap the brief
            # warns about: a first attempt at this assertion (`"13" in
            # text`) kept passing against the `len(top_calls)` mutation
            # below because of that unrelated coincidence.
            assert f"não capped): {app.state.cost.llm_calls}" in text
            assert "não capped): 10" not in text
            assert "llm calls: 5" not in text
            # The bug fix is label-shaped, not count-shaped (see docstring
            # above) -- this pins the actual string the old pane rendered,
            # so reverting back to `f"llm calls: {len(cost.top_calls)}"`
            # fails here even when the fixture's own `top_calls` count
            # happens to coincide with the real total.
            assert "llm calls:" not in text

    _run(go())


def test_e2e_cost_view_shows_phase_and_host_breakdown_from_real_events(tmp_path):
    """Wiring proof for the nine discarded fields: `cost_by_phase`/
    `cost_by_host` from the real fixture's `llm_call` events (`phase:
    "hunt"`, hosts `alpha.example.com`/`beta.example.com`) reach the
    rendered view through the real `Aggregator` fold -- not a synthetic
    `RunState` built by the test."""
    _seed_from_fixture(tmp_path, apex="e2e-cost-breakdown")

    async def go():
        app = CockpitApp("e2e-cost-breakdown", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            app.action_show_view("cost-view")
            await pilot.pause()
            from amaterasu.agent.tui.views.cost import CostView
            view = app.query_one("#cost-view", CostView)
            text = view.render_text()
            assert "hunt" in text
            assert "alpha.example.com" in text and "beta.example.com" in text
            # Real recorded totals from the fixture's two llm_call events
            # (0.1234 + 0.0876), not a hand-picked round number.
            assert "0.2110" in text
            # No chat question was asked in this run: a named gap, not "$0".
            chat = [ln for ln in text.splitlines() if "chat" in ln.lower()]
            assert (len(chat) == 1 and "nenhuma pergunta feita ainda" in chat[0]
                    and "$" not in chat[0])

    _run(go())


def test_e2e_cost_view_survives_a_framework_paint_with_leftover_height():
    """Same `_render()`-shadow trap `HealthView`'s own e2e test guards
    against (see above) -- this view must not shadow Textual's zero-arg
    `Widget._render()` paint hook either."""
    from textual.app import App
    from amaterasu.agent.tui.views.cost import CostView

    class Solo(App):
        def compose(self):
            yield CostView(id="c")

    async def go():
        app = Solo()
        async with app.run_test(size=(80, 30)) as pilot:
            await pilot.pause()
            await pilot.pause()
            assert app.is_running

    _run(go())


def test_e2e_a_real_question_reaches_a_rendered_answer(tmp_path):
    """Task 16, wiring proof: `i` opens chat on the Reasoning view, typing
    a question and pressing enter dispatches `ChatSession.ask()` (through
    the injected `FakeProvider`, off the UI thread), and the rendered
    answer appears on screen WITH its citation count -- not just that
    `ChatSession` works in isolation (that's `test_chat.py`'s job), but
    that the whole path from a keypress to a rendered row actually fires.
    Also pins the cost->`chat_cost_usd` wiring and that it never touches
    the real `events.jsonl`."""
    import json as _json

    from amaterasu.agent.provider import FakeProvider
    from amaterasu.agent.tui.views.reasoning import ReasoningView

    # The shared fixture (`sample_run_events.jsonl`) carries no `id` field
    # on any event at all (an intentionally old-shape log, per its own
    # "Task 2 threading gaps" degrade-honestly cases) -- that's the WRONG
    # fixture for a wiring test that needs a real, citable event id, so
    # this test writes its own minimal, current-shape log instead.
    real_id = "e1"
    apex_dir = tmp_path / "e2e-chat"
    apex_dir.mkdir(parents=True, exist_ok=True)
    events_path = apex_dir / "events.jsonl"
    events_path.write_text("\n".join(_json.dumps(ev) for ev in [
        {"type": "session_start", "id": "s1", "ts": "2026-01-01T00:00:00Z",
         "phase": "recon", "detail": {}},
        {"type": "finding", "id": real_id, "ts": "2026-01-01T00:00:05Z",
         "host": "alpha.example.com", "phase": "hunt", "agent_id": "hunt:alpha:1",
         "detail": {"vuln_class": "idor"}},
        {"type": "agent_dispatch", "id": "d1", "ts": "2026-01-01T00:00:01Z",
         "host": "alpha.example.com", "phase": "hunt", "agent_id": "strategist",
         "detail": {"agent_id": "hunt:alpha:1"}},
    ]) + "\n", encoding="utf-8")
    original_events = events_path.read_text(encoding="utf-8")
    canned = _json.dumps({
        "text": "o achado veio desse host.", "cited_event_ids": [real_id],
    })
    provider = FakeProvider(responses=[canned])

    async def go():
        app = CockpitApp("e2e-chat", targets_dir=tmp_path, provider=provider)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()
            await pilot.press("6")
            await pilot.pause()
            view = app.query_one("#reasoning-view", ReasoningView)
            assert view.mode == "tree"
            await pilot.press("i")
            await pilot.pause()
            assert view.mode == "chat"
            input_widget = app.query_one("#reasoning-chat-input", Input)
            assert input_widget.display is True
            assert input_widget.has_focus

            await pilot.press(*"o que aconteceu?")
            await pilot.press("enter")
            # The provider call runs in a worker thread -- give it real
            # wall-clock time to land rather than a single `pause()`.
            for _ in range(20):
                await pilot.pause()
                rows = view.visible_rows()
                if any("evento(s) citado" in m for _nid, m in rows):
                    break
            else:
                raise AssertionError("no answer row rendered in time")

            text = "\n".join(m for _nid, m in view.visible_rows())
            assert "> o que aconteceu?" in text
            assert "o achado veio desse host." in text
            assert "1 evento(s) citado(s)" in text

            # `esc` backs out of chat mode, one layer, same as every other
            # transient layer in this cockpit.
            await pilot.press("escape")
            await pilot.pause()
            assert view.mode == "tree"

        # The panel's own usage landed in cockpit.jsonl -- never in the
        # run's own events.jsonl, which must read byte-for-byte unchanged.
        cockpit_log = tmp_path / "e2e-chat" / "cockpit.jsonl"
        assert cockpit_log.exists()
        logged = _json.loads(cockpit_log.read_text(encoding="utf-8").splitlines()[-1])
        assert logged["cited_event_ids"] == [real_id]
        assert events_path.read_text(encoding="utf-8") == original_events


def test_e2e_chat_proposed_action_requires_confirmation_then_executes(tmp_path):
    """Task 17 wiring proof: a chat answer naming a `ProposedAction`
    reaches a CONFIRM CARD and is NOT executed on its own; only pressing
    `enter` on that card reaches the REAL control path
    (`controls.pause` -> `copilot_control.set_holder`) -- not a spy, the
    actual file write the orchestrator itself reads at its next phase
    boundary."""
    import json as _json

    from amaterasu.agent import copilot_control
    from amaterasu.agent.provider import FakeProvider
    from amaterasu.agent.tui.widgets.confirm import ConfirmModal

    apex_dir = tmp_path / "e2e-action"
    apex_dir.mkdir(parents=True, exist_ok=True)
    events_path = apex_dir / "events.jsonl"
    events_path.write_text(_json.dumps(
        {"type": "session_start", "id": "s1", "ts": "2026-01-01T00:00:00Z",
         "phase": "recon", "detail": {}}) + "\n", encoding="utf-8")

    canned = _json.dumps({
        "text": "vou pausar a execução agora.",
        "cited_event_ids": ["s1"],
        "action": {"kind": "pause", "target": "e2e-action",
                   "summary_pt": "pausar para revisar o lead"},
    })
    provider = FakeProvider(responses=[canned])

    async def go():
        app = CockpitApp("e2e-action", targets_dir=tmp_path, provider=provider)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()
            await pilot.press("6")
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()
            await pilot.press(*"pausa a execucao")
            await pilot.press("enter")
            # Same posture as `test_e2e_a_real_question_reaches_a_rendered_
            # answer` above: the provider call runs in a real worker
            # thread, so this gives it real wall-clock time to land rather
            # than relying on a single `pause()`.
            for _ in range(20):
                await pilot.pause()
                if "hidden" not in app.query_one("#confirm-modal").classes:
                    break
            else:
                raise AssertionError("confirm card never opened")

            # Named on the card, NOT yet executed -- the real control file
            # must not exist until the operator confirms.
            modal = app.query_one("#confirm-modal-widget", ConfirmModal)
            assert "e2e-action" in modal.render_text()
            assert not (apex_dir / "copilot-control.json").exists()

            await pilot.press("enter")
            await pilot.pause()

            assert "hidden" in app.query_one("#confirm-modal").classes
            assert copilot_control.read_control(apex_dir)["holder"] == "operator"

        # The chat panel's own ledger carries the action with explicit
        # authorship -- same `cockpit.jsonl`, never `events.jsonl`.
        cockpit_log = apex_dir / "cockpit.jsonl"
        actions = [_json.loads(l) for l in cockpit_log.read_text(encoding="utf-8").splitlines()
                   if '"chat_action"' in l]
        assert actions and actions[-1]["detail"]["origin"] == "chat"
        assert actions[-1]["detail"]["status"] == "executed"

    _run(go())


def test_e2e_confirm_card_declines_when_credentials_modal_opens_over_it(tmp_path):
    """Task 17 follow-up fix: opening order "card up, then modal". This
    branch already shipped exactly this shape of bug once (Task 7: `tab`
    was gated against the direct form, but the form opened
    unconditionally, so both ended up open at once -- the guard existed
    in only one direction). Here the stakes are higher: a pending
    confirm card EXECUTES on `enter`, so a critical human_needed arriving
    while one is open must DECLINE it outright, not merely hide it
    underneath the modal -- otherwise it could silently resurface and
    get confirmed well after the operator last read the target it
    named."""
    import json as _json

    from amaterasu.agent.tui.chat import ProposedAction

    apex_dir = tmp_path / "e2e-exclusion-1"
    apex_dir.mkdir(parents=True, exist_ok=True)
    (apex_dir / "events.jsonl").write_text("", encoding="utf-8")

    async def go():
        app = CockpitApp("e2e-exclusion-1", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()

            action = ProposedAction(kind="pause", target="e2e-exclusion-1")
            app._open_confirm(action)
            await pilot.pause()
            assert "hidden" not in app.query_one("#confirm-modal").classes
            assert app._pending_action is not None

            app.action_open_credentials_modal()
            await pilot.pause()

            # Exactly one of the two layers is visible -- never both.
            confirm_visible = "hidden" not in app.query_one("#confirm-modal").classes
            cred_visible = "hidden" not in app.query_one("#cred-modal").classes
            assert (confirm_visible, cred_visible) == (False, True)
            # The declined proposal must not silently resurface later --
            # `_pending_action` is CLEARED, not merely hidden underneath.
            assert app._pending_action is None

            await pilot.press("escape")
            await pilot.pause()

            # `esc` dismissed exactly the ONE visible layer (credentials);
            # the already-declined confirm card is not re-surfaced by it.
            assert "hidden" in app.query_one("#cred-modal").classes
            assert "hidden" in app.query_one("#confirm-modal").classes

        # The decline itself is recorded -- "every action originating
        # here is recorded" covers a drop as much as an execution.
        cockpit_log = apex_dir / "cockpit.jsonl"
        logged = _json.loads(cockpit_log.read_text(encoding="utf-8").splitlines()[-1])
        assert logged["detail"]["origin"] == "chat"
        assert logged["detail"]["status"] == "declined"
        assert logged["detail"]["kind"] == "pause"

    _run(go())


def test_e2e_confirm_card_closes_credentials_modal_when_it_opens_over_it(tmp_path):
    """The symmetric opening order: "modal up, then card". This direction
    was already guarded before the fix above (`_open_confirm` hides
    `#cred-modal` on its own way in) -- pinned here alongside the other
    direction so the mutual-exclusion invariant is tested both ways, not
    just the one that was missing."""
    from amaterasu.agent.tui.chat import ProposedAction

    apex_dir = tmp_path / "e2e-exclusion-2"
    apex_dir.mkdir(parents=True, exist_ok=True)
    (apex_dir / "events.jsonl").write_text("", encoding="utf-8")

    async def go():
        app = CockpitApp("e2e-exclusion-2", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()

            app.action_open_credentials_modal()
            await pilot.pause()
            assert "hidden" not in app.query_one("#cred-modal").classes

            action = ProposedAction(kind="pause", target="e2e-exclusion-2")
            app._open_confirm(action)
            await pilot.pause()

            confirm_visible = "hidden" not in app.query_one("#confirm-modal").classes
            cred_visible = "hidden" not in app.query_one("#cred-modal").classes
            assert (confirm_visible, cred_visible) == (True, False)

            await pilot.press("escape")
            await pilot.pause()

            # `esc` dismissed exactly the ONE visible layer (the confirm
            # card, declined); the credentials modal -- already closed by
            # the card's own opening -- is not re-surfaced by this `esc`.
            assert "hidden" in app.query_one("#confirm-modal").classes
            assert "hidden" in app.query_one("#cred-modal").classes
            assert app._pending_action is None

    _run(go())


def test_e2e_esc_decline_of_confirm_card_is_logged_with_authorship(tmp_path):
    """The plain, no-competing-overlay decline path: `esc` on an open
    confirm card drops it without executing -- and that drop is recorded
    with the same `origin: "chat"` authorship an execution gets, never
    silently."""
    import json as _json

    from amaterasu.agent.tui.chat import ProposedAction

    apex_dir = tmp_path / "e2e-esc-decline"
    apex_dir.mkdir(parents=True, exist_ok=True)
    (apex_dir / "events.jsonl").write_text("", encoding="utf-8")

    async def go():
        app = CockpitApp("e2e-esc-decline", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()

            action = ProposedAction(kind="directive", target="api.example.com",
                                     args={"vuln_class": "idor"})
            app._open_confirm(action)
            await pilot.pause()
            assert "hidden" not in app.query_one("#confirm-modal").classes

            await pilot.press("escape")
            await pilot.pause()

            assert "hidden" in app.query_one("#confirm-modal").classes
            assert app._pending_action is None

        cockpit_log = apex_dir / "cockpit.jsonl"
        logged = _json.loads(cockpit_log.read_text(encoding="utf-8").splitlines()[-1])
        assert logged["detail"]["origin"] == "chat"
        assert logged["detail"]["status"] == "declined"
        assert logged["detail"]["reason"] == "recusada pelo operador (esc)"
        assert logged["detail"]["kind"] == "directive"
        assert logged["detail"]["target"] == "api.example.com"

    _run(go())


def test_e2e_superseded_proposal_backstop_is_logged_if_ever_reached(tmp_path):
    """Defense in depth: the UI lock (`_chat_inflight`/`_pending_action`
    guard in `_submit_chat_question`) should make a live proposal ever
    reaching `_open_confirm` while another is already pending
    unreachable through the real keyboard path -- but `_open_confirm`
    itself still does not TRUST that, and logs a superseded proposal as
    "superseded" (never silently) if some other caller (a future one,
    or this direct call bypassing the UI lock) ever replaces a pending
    one without going through `_close_confirm` first."""
    import json as _json

    from amaterasu.agent.tui.chat import ProposedAction

    apex_dir = tmp_path / "e2e-superseded-backstop"
    apex_dir.mkdir(parents=True, exist_ok=True)
    (apex_dir / "events.jsonl").write_text("", encoding="utf-8")

    async def go():
        app = CockpitApp("e2e-superseded-backstop", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()

            first = ProposedAction(kind="pause", target="e2e-superseded-backstop")
            app._open_confirm(first)
            await pilot.pause()

            second = ProposedAction(kind="resume", target="e2e-superseded-backstop")
            app._open_confirm(second)
            await pilot.pause()

            assert app._pending_action is second

        cockpit_log = apex_dir / "cockpit.jsonl"
        records = [_json.loads(l) for l in cockpit_log.read_text(encoding="utf-8").splitlines()
                   if '"chat_action"' in l]
        superseded = [r for r in records if r["detail"]["status"] == "superseded"]
        assert len(superseded) == 1
        assert superseded[0]["detail"]["origin"] == "chat"
        assert superseded[0]["detail"]["kind"] == "pause"

    _run(go())


def test_e2e_second_chat_question_while_one_inflight_is_ignored_not_raced(tmp_path):
    """Task 17 fix (Important #2, coordinator review): a second question
    submitted before the first's answer lands must never race it for
    `_pending_action` -- that race is the one drop path in this task
    that would leave no `log_action` record at all. `_chat_inflight`
    serializes requests (one in flight at a time) and the chat input is
    disabled for the duration, so the second submission here is simply
    not accepted: no second question row, no silently discarded
    proposal."""
    import json as _json
    import threading

    from amaterasu.agent.tui.views.reasoning import ReasoningView

    apex_dir = tmp_path / "e2e-serialize"
    apex_dir.mkdir(parents=True, exist_ok=True)
    (apex_dir / "events.jsonl").write_text(_json.dumps(
        {"type": "session_start", "id": "s1", "ts": "2026-01-01T00:00:00Z",
         "phase": "recon", "detail": {}}) + "\n", encoding="utf-8")
    canned = _json.dumps({"text": "ok.", "cited_event_ids": ["s1"]})

    class _GatedProvider:
        """A `FakeProvider`-shaped stand-in that BLOCKS inside
        `complete()` until the test releases it -- a plain `FakeProvider`
        answers so fast (no real I/O) that the real worker thread can
        finish before the test ever gets a chance to observe the
        "inflight" window at all, which is exactly the race this test
        exists to pin deterministically rather than hope-for."""
        event_log = None

        def __init__(self, response: str) -> None:
            self._response = response
            self._release = threading.Event()

        def allow(self) -> None:
            self._release.set()

        def complete(self, prompt, **kwargs):
            self._release.wait(timeout=10)
            return self._response

    provider = _GatedProvider(canned)

    async def go():
        app = CockpitApp("e2e-serialize", targets_dir=tmp_path, provider=provider)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()
            await pilot.press("6")
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()
            view = app.query_one("#reasoning-view", ReasoningView)
            input_widget = app.query_one("#reasoning-chat-input", Input)

            await pilot.press(*"primeira pergunta")
            await pilot.press("enter")
            await pilot.pause()

            # The worker thread is now blocked inside `provider.complete()`
            # -- a real, observable "inflight" window, not a guess about
            # how fast a fake provider happens to answer.
            assert app._chat_inflight is True
            assert input_widget.disabled is True
            assert len(view._chat_messages) == 1

            # Drive the submit handler directly (a disabled `Input`
            # shouldn't even emit `Submitted`, but this pins the
            # `_chat_inflight` backstop too, not just the UI-level
            # disablement) with a second question while the first is
            # still outstanding.
            class _FakeSubmitted:
                value = "segunda pergunta"

            app._submit_chat_question(_FakeSubmitted())
            await pilot.pause()

            # Ignored, not raced: still exactly one question row, no
            # second provider call in flight.
            assert len(view._chat_messages) == 1

            provider.allow()
            for _ in range(20):
                await pilot.pause()
                if not app._chat_inflight:
                    break
            else:
                raise AssertionError("first answer never landed")

            assert input_widget.disabled is False
            assert len(view._chat_messages) == 1
            assert view._chat_messages[0]["question"] == "primeira pergunta"

    _run(go())


def test_e2e_ungrounded_proposal_opens_no_card_at_all(tmp_path):
    """Closes the test gap the coordinator's second re-review named: the
    citation-gate-for-actions fix was only proven at `ChatSession.
    propose()` level (`answer.action is None`), where `spy_controls.
    calls == []` is trivially true since `propose()` never calls
    `controls` at all. The property the brief actually asked for -- NO
    CARD, full stop -- is asserted here against the mounted app: a
    provider names a well-formed `pause` action but cites nothing real,
    and the confirm modal must never leave `hidden`."""
    import json as _json

    from amaterasu.agent.provider import FakeProvider

    apex_dir = tmp_path / "e2e-ungrounded"
    apex_dir.mkdir(parents=True, exist_ok=True)
    (apex_dir / "events.jsonl").write_text(_json.dumps(
        {"type": "session_start", "id": "s1", "ts": "2026-01-01T00:00:00Z",
         "phase": "recon", "detail": {}}) + "\n", encoding="utf-8")
    canned = _json.dumps({
        "text": "vou pausar a execução agora.",
        # No real citation at all -- the exact shape the fix closes.
        "cited_event_ids": [],
        "action": {"kind": "pause", "target": "e2e-ungrounded"},
    })
    provider = FakeProvider(responses=[canned])

    async def go():
        app = CockpitApp("e2e-ungrounded", targets_dir=tmp_path, provider=provider)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()
            await pilot.press("6")
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()
            await pilot.press(*"pausa a execucao")
            await pilot.press("enter")
            for _ in range(20):
                await pilot.pause()
                await asyncio.sleep(0.02)
                if not app._chat_inflight:
                    break
            else:
                raise AssertionError("answer never landed")

            # No card, full stop -- never hidden-then-shown, never shown
            # at all.
            assert "hidden" in app.query_one("#confirm-modal").classes
            assert app._pending_action is None
            # The real control path was never reached either (the whole
            # point of dropping the action): no confirm, no execution,
            # no `copilot-control.json`.
            assert not (apex_dir / "copilot-control.json").exists()
            # The input is usable again -- no card means nothing is
            # holding it locked.
            assert app.query_one("#reasoning-chat-input", Input).disabled is False

    _run(go())


def test_e2e_grounded_but_textless_proposal_opens_no_card_at_all(tmp_path):
    """The second requirement, at app level: a proposal needs a narrative
    as well as evidence. Real citation, empty prose -> the confirm modal
    never leaves `hidden`, and the error row says the explanation is what
    was missing."""
    import json as _json

    from amaterasu.agent.provider import FakeProvider
    from amaterasu.agent.tui.views.reasoning import ReasoningView

    apex_dir = tmp_path / "e2e-textless"
    apex_dir.mkdir(parents=True, exist_ok=True)
    (apex_dir / "events.jsonl").write_text(_json.dumps(
        {"type": "session_start", "id": "s1", "ts": "2026-01-01T00:00:00Z",
         "phase": "recon", "detail": {}}) + "\n", encoding="utf-8")
    canned = _json.dumps({
        "text": "", "cited_event_ids": ["s1"],
        "action": {"kind": "pause", "target": "e2e-textless"},
    })
    provider = FakeProvider(responses=[canned])

    async def go():
        app = CockpitApp("e2e-textless", targets_dir=tmp_path, provider=provider)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()
            await pilot.press("6")
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()
            await pilot.press(*"pausa a execucao")
            await pilot.press("enter")
            for _ in range(20):
                await pilot.pause()
                await asyncio.sleep(0.02)
                if not app._chat_inflight:
                    break
            else:
                raise AssertionError("answer never landed")

            assert "hidden" in app.query_one("#confirm-modal").classes
            assert app._pending_action is None
            assert not (apex_dir / "copilot-control.json").exists()
            assert app.query_one("#reasoning-chat-input", Input).disabled is False
            view = app.query_one("#reasoning-view", ReasoningView)
            text = "\n".join(m for _nid, m in view.visible_rows())
            assert "explicação" in text

    _run(go())


def test_e2e_provider_exception_leaves_chat_input_usable(tmp_path):
    """New Important (coordinator re-review): `_chat_inflight` was only
    cleared in `_apply_chat_answer`, reached via `call_from_thread` --
    with no `try/finally` around `session.propose()`/provider resolution
    in the worker, an exception there left the flag `True` forever and
    the chat input disabled for the rest of the session, with no error
    and no way back short of restarting the cockpit. A provider that
    raises (this repo's own 402-fail-loud posture makes this a designed-
    for case, not a hypothetical) must instead leave the input USABLE
    and say what happened."""
    import json as _json

    from amaterasu.agent.tui.views.reasoning import ReasoningView

    apex_dir = tmp_path / "e2e-provider-raises"
    apex_dir.mkdir(parents=True, exist_ok=True)
    (apex_dir / "events.jsonl").write_text(_json.dumps(
        {"type": "session_start", "id": "s1", "ts": "2026-01-01T00:00:00Z",
         "phase": "recon", "detail": {}}) + "\n", encoding="utf-8")

    class _RaisingProvider:
        event_log = None

        def complete(self, prompt, **kwargs):
            raise RuntimeError("402 Payment Required (simulated)")

    provider = _RaisingProvider()

    async def go():
        app = CockpitApp("e2e-provider-raises", targets_dir=tmp_path, provider=provider)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()
            await pilot.press("6")
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()
            await pilot.press(*"isso vai falhar")
            await pilot.press("enter")
            for _ in range(20):
                await pilot.pause()
                await asyncio.sleep(0.02)
                if not app._chat_inflight:
                    break
            else:
                raise AssertionError(
                    "_chat_inflight stayed True -- the input would be "
                    "disabled for the rest of the session")

            input_widget = app.query_one("#reasoning-chat-input", Input)
            assert input_widget.disabled is False
            assert "hidden" in app.query_one("#confirm-modal").classes
            # Says what happened -- not a silently dead panel.
            view = app.query_one("#reasoning-view", ReasoningView)
            text = "\n".join(m for _nid, m in view.visible_rows())
            assert "402 Payment Required" in text or "falha" in text.lower()

            # And the panel is genuinely usable again, not just unlocked
            # in name: a second question can actually be asked. (`i`
            # refocuses the input -- disabling/re-enabling it blurred it,
            # the same one keypress an operator would use to get back to
            # typing; this is not re-testing the lock itself.)
            await pilot.press("i")
            await pilot.pause()
            await pilot.press(*"outra pergunta")
            await pilot.press("enter")
            for _ in range(20):
                await pilot.pause()
                if len(view._chat_messages) >= 2:
                    break
            assert len(view._chat_messages) == 2

    _run(go())


def test_e2e_provider_resolution_exception_leaves_chat_input_usable(tmp_path, monkeypatch):
    """Same Important, the OTHER injection point the coordinator named:
    `ChatSession.propose()` already catches a `provider.complete()`
    raise internally (see the sibling test above) -- but `resolve_chat_
    provider()` runs BEFORE `propose()` is even called, outside that
    internal catch, when no provider was injected (the real, non-test
    path: `provider=None`). A raise there (a malformed `DEFAULT_PROVIDER`
    config, a broken client construction -- the shape a real 402-at-
    construction-time failure would take) is exactly the gap the missing
    `try`/`except` in `_run_chat_ask` left open; this pins THAT specific
    path, not the one already covered by `propose()`'s own try."""
    import json as _json

    from amaterasu.agent.tui import app as app_mod
    from amaterasu.agent.tui.views.reasoning import ReasoningView

    def _raise_resolution(*a, **kw):
        raise RuntimeError("402 Payment Required (simulated, at resolution)")

    monkeypatch.setattr(app_mod, "resolve_chat_provider", _raise_resolution)

    apex_dir = tmp_path / "e2e-resolve-raises"
    apex_dir.mkdir(parents=True, exist_ok=True)
    (apex_dir / "events.jsonl").write_text(_json.dumps(
        {"type": "session_start", "id": "s1", "ts": "2026-01-01T00:00:00Z",
         "phase": "recon", "detail": {}}) + "\n", encoding="utf-8")

    async def go():
        # No `provider=` -- forces the real `resolve_chat_provider()` call
        # inside the worker, the exact call site this test replaces.
        app = CockpitApp("e2e-resolve-raises", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()
            await pilot.press("6")
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()
            await pilot.press(*"isso tambem vai falhar")
            await pilot.press("enter")
            for _ in range(20):
                await pilot.pause()
                await asyncio.sleep(0.02)
                if not app._chat_inflight:
                    break
            else:
                raise AssertionError(
                    "_chat_inflight stayed True after a resolution-time "
                    "exception -- the input would be disabled for the "
                    "rest of the session")

            input_widget = app.query_one("#reasoning-chat-input", Input)
            assert input_widget.disabled is False
            assert "hidden" in app.query_one("#confirm-modal").classes
            view = app.query_one("#reasoning-view", ReasoningView)
            text = "\n".join(m for _nid, m in view.visible_rows())
            assert "402 Payment Required" in text or "falha" in text.lower()

    _run(go())


def test_e2e_second_question_while_card_still_open_is_ignored_not_raced(tmp_path):
    """Residual on Important #2 (coordinator re-review): the original fix
    only serialized the REQUEST, not the PROPOSAL -- once the first
    answer landed the input re-enabled before the card was resolved, so
    a second question while the card was still up could overwrite
    `_pending_action` unlogged, the same gap reopened one step later.
    Chosen fix (stated deliberately, per the coordinator's lean): lock
    the input until the pending card is resolved, not merely until the
    request completes -- two cards competing for the same `enter` is
    exactly the confusion the mutual-exclusion work has been eliminating
    all task."""
    import json as _json

    from amaterasu.agent.provider import FakeProvider
    from amaterasu.agent.tui.views.reasoning import ReasoningView

    apex_dir = tmp_path / "e2e-card-lock"
    apex_dir.mkdir(parents=True, exist_ok=True)
    (apex_dir / "events.jsonl").write_text(_json.dumps(
        {"type": "session_start", "id": "s1", "ts": "2026-01-01T00:00:00Z",
         "phase": "recon", "detail": {}}) + "\n", encoding="utf-8")
    canned = _json.dumps({
        "text": "vou pausar a execução agora.",
        "cited_event_ids": ["s1"],
        "action": {"kind": "pause", "target": "e2e-card-lock"},
    })
    provider = FakeProvider(responses=[canned])

    async def go():
        app = CockpitApp("e2e-card-lock", targets_dir=tmp_path, provider=provider)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()
            await pilot.press("6")
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()
            view = app.query_one("#reasoning-view", ReasoningView)
            input_widget = app.query_one("#reasoning-chat-input", Input)

            await pilot.press(*"pausa a execucao")
            await pilot.press("enter")
            for _ in range(20):
                await pilot.pause()
                if "hidden" not in app.query_one("#confirm-modal").classes:
                    break
            else:
                raise AssertionError("confirm card never opened")

            # The request itself is long done (the provider already
            # answered) -- `_chat_inflight` is False -- but the card is
            # still up, and the input must STILL be locked.
            assert app._chat_inflight is False
            assert app._pending_action is not None
            assert input_widget.disabled is True

            class _FakeSubmitted:
                value = "segunda pergunta"

            app._submit_chat_question(_FakeSubmitted())
            await pilot.pause()

            # Ignored, not raced: the pending action is still the FIRST
            # proposal, untouched, and no second question row exists.
            assert len(view._chat_messages) == 1
            assert app._pending_action.target == "e2e-card-lock"

            await pilot.press("enter")
            await pilot.pause()
            assert input_widget.disabled is False

    _run(go())


def test_confirm_card_with_bracketed_model_text_does_not_crash_and_opens_visible(tmp_path):
    """C2: `summary_pt`/`target` are model/remote text and may contain an
    unmatched bracket (e.g. an endpoint path like "[/api/v1/users]"). Must
    render visibly, not raise and not silently eat the text."""
    from amaterasu.agent.tui.chat import ProposedAction
    from amaterasu.agent.tui.widgets.confirm import ConfirmModal

    apex_dir = tmp_path / "e2e-bracket"
    apex_dir.mkdir(parents=True, exist_ok=True)
    (apex_dir / "events.jsonl").write_text("", encoding="utf-8")

    action = ProposedAction(
        kind="pause", target="api.x.com",
        summary_pt="o endpoint [/api/v1/users] respondeu 500",
    )

    async def go():
        app = CockpitApp("e2e-bracket", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            app._open_confirm(action)
            await pilot.pause()
            assert "hidden" not in app.query_one("#confirm-modal").classes
            assert app._pending_action is action
            modal = app.query_one("#confirm-modal-widget", ConfirmModal)
            body = modal.query_one("#confirm-text")
            # The literal text must survive -- escaped, not eaten.
            assert "/api/v1/users" in str(body.content)

    _run(go())


def test_open_confirm_render_failure_leaves_no_pending_action(tmp_path, monkeypatch):
    """C2: if rendering the card's text ever raises for some other reason,
    `_pending_action` must NOT have been set and the modal must stay
    hidden -- the old ordering left a pending-but-hidden action that no
    key (enter/esc) could ever clear.

    The failure is now CONTAINED rather than propagated: it is also recorded,
    the widget's own `_action` is reset (so `confirm()` isn't left armed behind
    a hidden card) and the chat input is re-enabled (so the operator isn't left
    with a disabled input and no layer for `esc` to reach)."""
    import amaterasu.agent.tui.widgets.confirm as confirm_mod
    from amaterasu.agent.tui.chat import ProposedAction
    from amaterasu.agent.tui.widgets.confirm import ConfirmModal

    apex_dir = tmp_path / "e2e-renderfail"
    apex_dir.mkdir(parents=True, exist_ok=True)
    (apex_dir / "events.jsonl").write_text("", encoding="utf-8")

    action = ProposedAction(kind="pause", target="api.x.com", summary_pt="ok")

    def _boom(_action):
        raise ValueError("boom")

    async def go():
        app = CockpitApp("e2e-renderfail", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            monkeypatch.setattr(confirm_mod, "render_confirm_text", _boom)
            app._set_chat_input_enabled(False)      # the real pre-proposal state
            app._open_confirm(action)               # contained, not raised
            assert app._pending_action is None
            assert "hidden" in app.query_one("#confirm-modal").classes
            modal = app.query_one("#confirm-modal-widget", ConfirmModal)
            assert modal.action is None             # confirm() cannot fire
            assert app.query_one("#reasoning-chat-input", Input).disabled is False

    _run(go())
