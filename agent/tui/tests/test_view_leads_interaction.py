"""Mounted behavior of the Leads view: scroll/selection survival across a
live poll sequence that includes an open (in-progress) lead.

Fix round 2. `_load()` deliberately re-evaluates an in-progress/unfinished
row every call (its label depends on `run_ended`, not just its dict), but
`_sync_list`'s diff -- copied from `FindingsView`, where it is safe because
a finding dict never changes once logged -- is purely identity-based. The
first version of this fix built a brand-new `LeadRow` object for the open
lead on EVERY `_load()`, even when nothing about it had changed, which made
every poll look like "nothing in common with before" to the diff: a full
`clear_options()` + rebuild + scroll-to-end, every tick, exactly while an
operator watching a live run is most likely to be scrolled away from the
bottom with a row selected. These tests pin that this cannot happen again:
  - several ticks with NO change to the open lead must leave the scroll
    offset, the highlighted index, and the mounted `Option` object itself
    untouched (the previous bug's exact failure mode);
  - a genuine content change (the open lead's label flips once the run
    ends) must still update the ON-SCREEN text, but via
    `replace_option_prompt_at_index` -- never remove/re-add -- so scroll
    and highlight survive THAT too.
"""
from __future__ import annotations

import asyncio
from pathlib import Path

from textual.app import App
from textual.widgets import OptionList

from amaterasu.agent.tui.aggregate import RunState
from amaterasu.agent.tui.views.leads import LeadsView

_TIMEOUT = 20
_TCSS = str(Path(__file__).resolve().parent.parent / "cockpit.tcss")


def _run(coro):
    return asyncio.run(asyncio.wait_for(coro, timeout=_TIMEOUT))


def _settled(i: int) -> dict:
    return {
        "lead_key": f"lead-{i}", "vuln_class": "idor", "host": "api.example.com",
        "outcome": "capped", "cut_reason": "no_candidate", "reason": "no_candidate",
        "turns_used": 3,
    }


def _open_lead() -> dict:
    return {
        "lead_key": "lead-open", "vuln_class": "ssrf", "host": "live.example.com",
        "outcome": None, "turns_used": None,
    }


def _leads() -> list[dict]:
    # Enough settled rows to make the list scrollable at a small viewport,
    # plus one still-open lead at the tail -- the shape that triggered the
    # bug (an in-progress row re-evaluated on every load, sitting among
    # otherwise-stable rows).
    return [_settled(i) for i in range(40)] + [_open_lead()]


class _Host(App):
    """The view alone, with the real stylesheet -- same pattern
    `test_view_activity_interaction.py` establishes."""
    CSS_PATH = _TCSS

    def compose(self):
        yield LeadsView(id="leads-view")


async def _settle(pilot):
    await pilot.pause()
    await pilot.pause()


def test_live_poll_preserves_scroll_and_highlight_while_an_open_lead_sits_unchanged():
    async def go():
        leads = _leads()
        state = RunState(leads=leads)
        async with _Host().run_test(size=(100, 14)) as pilot:
            view = pilot.app.query_one(LeadsView)
            ol = view.query_one("#leads-list", OptionList)

            view.update(state, run_ended=False)
            await _settle(pilot)
            assert ol.max_scroll_y > 0  # the fixture must actually be scrollable

            ol.scroll_to(y=3, animate=False)
            ol.highlighted = 5
            await _settle(pilot)
            survivor = ol.get_option_at_index(5)

            # Several ticks, same state, same dict identities, no change to
            # the open lead's outcome (`run_ended` stays False) -- this is
            # the exact "nothing happened" case the old code still
            # rebuilt on.
            for _ in range(5):
                view.update(state, run_ended=False)
                await _settle(pilot)
                assert ol.scroll_y == 3, "scroll offset must survive an idle tick"
                assert ol.highlighted == 5, "selection must survive an idle tick"
                assert ol.get_option_at_index(5) is survivor, (
                    "the option object itself must never be replaced when "
                    "nothing about its row changed"
                )

    _run(go())


def test_open_lead_label_flip_updates_text_in_place_without_moving_scroll_or_highlight():
    async def go():
        leads = _leads()
        state = RunState(leads=leads)
        async with _Host().run_test(size=(100, 14)) as pilot:
            view = pilot.app.query_one(LeadsView)
            ol = view.query_one("#leads-list", OptionList)

            view.update(state, run_ended=False)
            await _settle(pilot)
            open_idx = next(
                i for i, r in enumerate(view.visible_rows()) if r.lead_key == "lead-open"
            )
            assert "em andamento" in ol.get_option_at_index(open_idx).prompt

            ol.scroll_to(y=3, animate=False)
            ol.highlighted = 5
            await _settle(pilot)

            # The run ends -- the SAME lead dict, no hunt_verdict, must now
            # read as unfinished, not in-progress.
            view.update(state, run_ended=True)
            await _settle(pilot)

            assert "não concluído" in ol.get_option_at_index(open_idx).prompt
            assert "em andamento" not in ol.get_option_at_index(open_idx).prompt
            assert ol.scroll_y == 3, "a label-only change must not move the scroll"
            assert ol.highlighted == 5, "a label-only change must not move the selection"

    _run(go())
