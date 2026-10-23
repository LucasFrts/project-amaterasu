"""Tests for the Leads view (Task 13, spec §6.4).

The core requirement: a lead the pipeline merely ran out of budget on must
read visibly differently from one it investigated to a real conclusion, and
a lead with no verdict at all must read as a third, distinct state --
"em andamento" while the run is live, never folded into either "dead"
category. These tests pin:
  - a row states turns-used (over max, when known) and the verbatim
    cut_reason -- see `views/leads.py`'s module docstring GAP #1 on why no
    real emitted lead carries a `max_turns` today;
  - a lead with no verdict reads `.outcome == "em andamento"`, not a style
    shared with either settled category (GAP #2: this never actually
    happens via the real pipeline today -- `state.leads` holds only
    verdicted leads by design -- so this is the view's defensive branch,
    exercised here only through a hand-built fixture);
  - a budget-cut lead and a real-negative lead get different `.style`;
  - a lead with no verdict on an ENDED run reads as unfinished, not as
    "in progress" (a run that is over is not still working anything);
  - every `theme.STYLES` token this view introduces is actually exercised
    through `theme.badge()` -- `badge()` raises on an unknown token.
"""
from __future__ import annotations

import pytest

from amaterasu.agent.tui import theme
from amaterasu.agent.tui.aggregate import RunState
from amaterasu.agent.tui.views.leads import LeadsView, _row_for


def _lead(**kw) -> dict:
    base = {
        "lead_key": "https://api.example.com/x|id|idor",
        "vuln_class": "idor",
        "host": "api.example.com",
        "outcome": "capped",
        "reason": "no_progress",
        "cut_reason": "no_progress",
        "turns_used": 3,
    }
    base.update(kw)
    return base


def state_with_verdict(*, turns_used: int, cut_reason: str,
                        max_turns: int | None = 15, outcome: str = "capped") -> RunState:
    return RunState(leads=[_lead(
        turns_used=turns_used, cut_reason=cut_reason, reason=cut_reason,
        max_turns=max_turns, outcome=outcome,
    )])


def _open_lead_dict() -> dict:
    """A dispatched-but-not-yet-verdicted lead -- no `outcome` key at all.
    See the module docstring's GAP #2: no real `_h_hunt_verdict`-only fold
    ever produces this; it is a hand-built fixture for the defensive branch."""
    d = _lead()
    del d["outcome"]
    return d


state_with_open_lead = RunState(leads=[_open_lead_dict()])


def state_with_both() -> RunState:
    budget_cut = _lead(outcome="capped", cut_reason="no_progress", reason="no_progress")
    real_negative = _lead(outcome="capped", cut_reason="no_candidate",
                           reason="no_candidate", lead_key="https://api.example.com/y|id|idor")
    return RunState(leads=[budget_cut, real_negative])


# -- step 1: the brief's three tests, against the real API -------------------

def test_row_shows_turns_used_over_max_and_cut_reason():
    r = LeadsView().rows(state_with_verdict(turns_used=7, cut_reason="budget"))[0]
    assert "7/15" in r.text and "budget" in r.text


def test_live_lead_without_verdict_shows_as_in_progress_not_dead():
    assert LeadsView().rows(state_with_open_lead)[0].outcome == "em andamento"


def test_budget_cut_is_styled_differently_from_a_real_negative():
    rows = LeadsView().rows(state_with_both())
    assert rows[0].style != rows[1].style


# -- additional coverage -------------------------------------------------

def test_confirmed_lead_is_styled_as_positive():
    state = RunState(leads=[_lead(outcome="confirmed", cut_reason="candidate_promoted",
                                   reason="candidate_promoted")])
    r = LeadsView().rows(state)[0]
    assert r.style == "lead_confirmed"


def test_killed_lead_is_a_real_negative_same_style_as_no_candidate():
    killed = RunState(leads=[_lead(outcome="killed", cut_reason="agent_killed",
                                    reason="agent_killed")])
    no_candidate = RunState(leads=[_lead(outcome="capped", cut_reason="no_candidate",
                                          reason="no_candidate")])
    r_killed = LeadsView().rows(killed)[0]
    r_nc = LeadsView().rows(no_candidate)[0]
    assert r_killed.style == r_nc.style == "lead_negative"


def test_no_verdict_on_an_ended_run_reads_as_unfinished_not_in_progress():
    v = LeadsView()
    rows = v.rows(RunState(leads=[_open_lead_dict()]), run_ended=True)
    assert rows[0].outcome != "em andamento"
    assert rows[0].style != "lead_in_progress"
    assert rows[0].style == "lead_unfinished"


def test_no_max_turns_shows_bare_turn_count_not_a_fabricated_denominator():
    r = LeadsView().rows(state_with_verdict(turns_used=5, cut_reason="no_progress",
                                             max_turns=None))[0]
    assert "5/" not in r.text
    assert "turnos: 5" in r.text


def test_missing_turns_used_shows_named_gap_not_zero():
    state = RunState(leads=[_lead(outcome="capped", cut_reason="no_progress",
                                   turns_used=None)])
    r = LeadsView().rows(state)[0]
    assert "turnos: desconhecido" in r.text
    assert r.turns_used is None


def test_page_limit_truncation_is_stated_on_screen():
    v = LeadsView()
    many = [_lead(lead_key=f"lead-{i}") for i in range(60)]
    v.rows(RunState(leads=many))
    assert v.hidden_count() == 10
    assert len(v.visible_rows()) == 50


def test_rows_returns_loaded_rows_not_only_visible_page():
    v = LeadsView()
    many = [_lead(lead_key=f"lead-{i}") for i in range(60)]
    assert len(v.rows(RunState(leads=many))) == 60


def test_long_lead_key_is_truncated_with_an_ellipsis():
    long_key = "https://api.example.com/" + "x" * 80 + "|id|idor"
    state = RunState(leads=[_lead(lead_key=long_key)])
    r = LeadsView().rows(state)[0]
    assert "…" in r.text
    assert long_key not in r.text


@pytest.mark.parametrize("style,glyph,text", [
    ("lead_confirmed", "✓", "confirmado"),
    ("lead_negative", "○", "investigado"),
    ("lead_budget_cut", "■", "cortado por orçamento"),
    ("lead_in_progress", "▶", "em andamento"),
    ("lead_unfinished", "■", "não concluído"),
])
def test_every_badge_style_this_view_uses_is_registered(style, glyph, text):
    # badge() raises on an unknown token -- this is the crash path the
    # theme module's own docstring warns an untested token leaves open.
    badge = theme.badge(style, glyph, text, env={})
    assert glyph in badge.plain and text in badge.plain


def test_row_for_is_a_pure_function_no_mount_required():
    row = _row_for(_lead(outcome="confirmed"), run_ended=False)
    assert row.outcome == "confirmado"
    assert row.vuln_class == "idor"
    assert row.host == "api.example.com"
