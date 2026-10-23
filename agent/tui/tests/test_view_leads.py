"""Tests for the Leads view (Task 13, spec §6.4).

The core requirement: a lead the pipeline merely ran out of budget on must
read visibly differently from one it investigated to a real conclusion, and
a lead with no verdict at all must read as a third, distinct state --
"em andamento" while the run is live, never folded into either "dead"
category. These tests pin:
  - a row states turns-used (and, never a fabricated limit -- see
    `views/leads.py`'s module docstring on why no real emitted lead ever
    carries a `max_turns`, and why this view names that gap instead of
    rendering a denominator nobody recorded);
  - a lead with no verdict reads `.outcome == "em andamento"` -- a state
    `aggregate.py`'s `_h_agent_dispatch` now seeds for real, at dispatch
    time, not only a hand-built test fixture (see `test_aggregate.py`'s own
    `test_lead_enters_state_on_dispatch_before_any_verdict` for the fold
    half of this proof; these tests cover the view's read of that shape);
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
                        outcome: str = "capped",
                        max_turns: int | None = None) -> RunState:
    return RunState(leads=[_lead(
        turns_used=turns_used, cut_reason=cut_reason, reason=cut_reason,
        outcome=outcome, max_turns=max_turns,
    )])


def _open_lead_dict() -> dict:
    """The exact shape `aggregate.py`'s `_h_agent_dispatch` now seeds for a
    lead_key-bearing dispatch, before any `hunt_verdict` lands: `outcome`
    is explicitly `None` (see that handler), not merely an absent key --
    this fixture mirrors the real dict shape, not a hand-invented one."""
    d = _lead()
    d["outcome"] = None
    return d


state_with_open_lead = RunState(leads=[_open_lead_dict()])


def state_with_both() -> RunState:
    budget_cut = _lead(outcome="capped", cut_reason="no_progress", reason="no_progress")
    real_negative = _lead(outcome="capped", cut_reason="no_candidate",
                           reason="no_candidate", lead_key="https://api.example.com/y|id|idor")
    return RunState(leads=[budget_cut, real_negative])


# -- step 1: the brief's three tests, against the real API -------------------
# (the first one's assertion was corrected per code review: the brief's own
# literal "7/15" implied a max_turns no real hunt_verdict ever carries --
# see the module docstring. The row now states the real count plus a named
# gap for the limit instead.)

def test_row_shows_turns_used_and_names_the_unrecorded_limit():
    r = LeadsView().rows(state_with_verdict(turns_used=7, cut_reason="budget"))[0]
    assert "turnos: 7" in r.text
    assert "limite não registrado" in r.text
    assert "budget" in r.text
    assert "7/" not in r.text  # never a fabricated denominator


def test_row_shows_the_real_denominator_when_max_turns_is_known():
    """I10: orchestrator.py now threads max_turns through agent_dispatch's
    detail -- a lead whose entry carries one renders the real fraction,
    not the named gap."""
    r = LeadsView().rows(state_with_verdict(turns_used=7, cut_reason="budget",
                                            max_turns=15))[0]
    assert "turnos: 7/15" in r.text
    assert "limite não registrado" not in r.text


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


def test_open_lead_re_evaluates_run_ended_on_every_load_but_a_settled_one_does_not():
    """A still-open lead must flip from "em andamento" to "não concluído"
    the moment `run_ended` turns True on a later poll of the SAME dict
    (identity unchanged -- the real aggregator mutates nothing, it only
    replaces the dict once the verdict lands); a settled row's label must
    never be recomputed once decided."""
    v = LeadsView()
    d = _open_lead_dict()
    state = RunState(leads=[d])
    assert v.rows(state, run_ended=False)[0].outcome == "em andamento"
    assert v.rows(state, run_ended=True)[0].outcome != "em andamento"

    settled = RunState(leads=[_lead(outcome="confirmed")])
    before = v.rows(settled, run_ended=False)[0]
    after = v.rows(settled, run_ended=True)[0]
    assert before.outcome == after.outcome == "confirmado"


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
