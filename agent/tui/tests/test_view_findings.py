"""Tests for the Findings view + its popup detail (Task 12, spec §6.3).

The core requirement: a candidate still under evaluation must never read
like a fully-reviewed finding. These tests pin:
  - a confirmed (gate-passed) finding and an unconfirmed candidate render
    visibly different rows, each naming the 7-Question Gate state;
  - detail opens as a popup over the dimmed list, not a third pane;
  - `esc` closes the popup first, consuming the key -- it never also
    requests an app quit in the same press (layered escape, one layer per
    press, the same invariant `views/activity.py::leave_filter()`
    establishes for its own layers);
  - the popup states evidence/PoC/scope-audit as "indisponível" when
    absent, never a blank line, and never implies the gate ran when it
    has not;
  - every `theme.STYLES` token this view introduces (`gate_passed`,
    `gate_pending`) is actually exercised through `theme.badge()` --
    `badge()` raises on an unknown token, so an untested token is a crash
    path (see `theme.py`'s own module docstring on why this matters).
"""
from __future__ import annotations

import pytest

from amaterasu.agent.tui import theme
from amaterasu.agent.tui.aggregate import RunState
from amaterasu.agent.tui.views.findings import FindingsView, _popup_content_for, _row_for
from amaterasu.agent.tui.widgets.popup import PopupContent, render_popup_text


def _confirmed(host: str = "api.example.com", vuln_class: str = "idor") -> dict:
    return {"host": host, "vuln_class": vuln_class, "confirmed": True, "severity": "high"}


def _candidate(host: str = "api.example.com", vuln_class: str = "ssrf") -> dict:
    return {"host": host, "vuln_class": vuln_class, "confirmed": False}


def state_with(findings: list[dict]) -> RunState:
    return RunState(findings=findings)


# -- step 1: the brief's three tests, against the real API -------------------

def test_detail_opens_as_popup_over_dimmed_list():
    v = FindingsView()
    v.update(state_with([_confirmed()]))
    v.open_detail(0)
    assert v.popup_open and v.list_dimmed


def test_escape_closes_popup_before_quitting():
    v = FindingsView()
    v.update(state_with([_confirmed()]))
    v.open_detail(0)
    v.on_escape()
    assert not v.popup_open and not v.app_quit_requested


def test_finding_row_shows_seven_question_gate_state():
    v = FindingsView()
    v.update(state_with([_confirmed()]))
    assert "7Q" in v.rows()[0].text


# -- the core requirement: candidate vs. gate-passed must visibly differ ----

def test_confirmed_and_candidate_rows_differ_in_every_signal():
    v = FindingsView()
    v.update(state_with([_confirmed(), _candidate()]))
    confirmed_row, candidate_row = v.rows()
    assert confirmed_row.gate_passed is True
    assert candidate_row.gate_passed is False
    # Three independent signals must differ -- never color alone.
    assert confirmed_row.badge_style != candidate_row.badge_style
    assert confirmed_row.badge_glyph != candidate_row.badge_glyph
    assert confirmed_row.gate_label != candidate_row.gate_label
    assert "candidato" in candidate_row.gate_label
    assert "candidato" not in confirmed_row.gate_label


def test_candidate_row_never_reads_as_reviewed():
    """Direct pin on the brief's stated failure mode: an unreviewed
    candidate reading like a completed finding."""
    row = _row_for(_candidate())
    assert row.gate_passed is False
    assert "aprovado" not in row.gate_label
    assert "não revisado" in row.gate_label or "candidato" in row.gate_label


# -- escape is one layer per press, not two collapsed into one --------------

def test_escape_with_no_popup_open_requests_quit_not_a_crash():
    v = FindingsView()
    v.update(state_with([_confirmed()]))
    consumed = v.on_escape()
    assert consumed is False
    assert v.app_quit_requested is True
    assert v.popup_open is False


def test_escape_consumes_the_popup_layer_and_reports_so():
    v = FindingsView()
    v.update(state_with([_confirmed()]))
    v.open_detail(0)
    consumed = v.on_escape()
    assert consumed is True


def test_opening_a_new_detail_clears_a_stale_quit_request():
    """A quit request from a prior bare `esc` must not survive into the
    next popup open -- otherwise a popup opened after that press would
    read as "about to quit" even though the operator just opened it."""
    v = FindingsView()
    v.update(state_with([_confirmed(), _candidate()]))
    v.on_escape()
    assert v.app_quit_requested is True
    v.open_detail(0)
    assert v.app_quit_requested is False


# -- popup content: evidence tied to gate state, absence never blank --------

def test_popup_for_confirmed_finding_states_evidence_and_poc():
    row = _row_for({**_confirmed(), "evidence": "resp 200, account B's orders returned",
                     "poc": "evidence/idor-poc.http", "scope_audit": "in-scope: api.example.com"})
    content = _popup_content_for(row)
    text = render_popup_text(content)
    assert "resp 200" in text
    assert "PoC: evidence/idor-poc.http" in text
    assert "auditoria de escopo: in-scope" in text
    assert "7Q aprovado" in text


def test_popup_for_candidate_never_claims_the_gate_ran():
    row = _row_for(_candidate())
    content = _popup_content_for(row)
    text = render_popup_text(content)
    assert "ainda não aplicado" in text
    # Must not print a "questions satisfied" line for a candidate -- that
    # would imply the gate ran and found nothing, a different (false)
    # claim than "the gate never ran".
    assert "evidência por pergunta" not in text


def test_popup_absent_evidence_poc_and_scope_audit_render_explicitly():
    row = _row_for(_confirmed())  # no evidence/poc/scope_audit keys at all
    content = _popup_content_for(row)
    text = render_popup_text(content)
    assert "(sem atribuição a pergunta): indisponível" in text
    assert "PoC: indisponível" in text
    assert "auditoria de escopo: indisponível" in text
    # Never a blank line standing in for an absent field.
    assert "\n\n" not in text


def test_popup_empty_string_evidence_treated_as_absent():
    """The orchestrator's own `sd.confirm({..., "evidence": ""})` call
    already treats an empty string as "nothing here" -- this view must
    not invent a distinct "empty" state the data doesn't make."""
    row = _row_for({**_confirmed(), "evidence": ""})
    content = _popup_content_for(row)
    assert content.evidence is None


def test_popup_confirmed_without_attribution_names_the_telemetry_gap():
    """No producer records per-question attribution today. A gate-passed
    finding must say THAT, never render an empty list reading as 'no
    questions were satisfied' (a different, false fact)."""
    from amaterasu.agent.tui.widgets.popup import ATTRIBUTION_GAP
    text = render_popup_text(_popup_content_for(_row_for(_confirmed())))
    assert ATTRIBUTION_GAP in text
    assert "não registra quais perguntas" in text
    assert "nenhuma pergunta" not in text.lower()


def test_popup_unattributed_evidence_is_labelled_unattributed():
    row = _row_for({**_confirmed(), "evidence": "resp 200"})
    text = render_popup_text(_popup_content_for(row))
    assert "evidência (sem atribuição a pergunta): resp 200" in text


def test_popup_attributes_evidence_to_the_question_it_satisfied():
    from amaterasu.agent.tui.widgets.popup import ATTRIBUTION_GAP
    row = _row_for({**_confirmed(), "gate_evidence": [
        {"question": "Q1 alcançável", "evidence": "GET /orders/7 -> 200"},
        {"question": "Q3 impacto", "evidence": "dados de outra conta"},
    ]})
    text = render_popup_text(_popup_content_for(row))
    assert "Q1 alcançável: GET /orders/7 -> 200" in text
    assert "Q3 impacto: dados de outra conta" in text
    assert ATTRIBUTION_GAP not in text


def test_malformed_gate_evidence_is_skipped_not_guessed():
    from amaterasu.agent.tui.widgets.popup import ATTRIBUTION_GAP
    row = _row_for({**_confirmed(), "gate_evidence": ["x", {"evidence": "no question"}, None]})
    text = render_popup_text(_popup_content_for(row))
    assert ATTRIBUTION_GAP in text


def test_candidate_popup_has_no_attribution_section_even_if_data_present():
    from amaterasu.agent.tui.widgets.popup import ATTRIBUTION_GAP
    row = _row_for({**_candidate(), "gate_evidence": [{"question": "Q1", "evidence": "e"}]})
    text = render_popup_text(_popup_content_for(row))
    assert "ainda não aplicado" in text
    assert ATTRIBUTION_GAP not in text
    assert "Q1: e" not in text


# -- orphaned popup: display must not outlive the row it describes ----------

def test_popup_closes_when_its_backing_row_leaves_the_window():
    from amaterasu.agent.tui.views.findings import PAGE_LIMIT
    findings = [_confirmed(host=f"h{i}.example.com") for i in range(PAGE_LIMIT)]
    v = FindingsView()
    v.update(state_with(findings))
    v.open_detail(0)  # the oldest visible row
    assert v.popup_open
    findings.append(_confirmed(host="new.example.com"))  # pushes row 0 out
    v.update(state_with(findings))
    assert not v.popup_open and not v.list_dimmed


def test_popup_stays_open_while_its_row_is_still_visible():
    findings = [_confirmed(), _candidate()]
    v = FindingsView()
    v.update(state_with(findings))
    v.open_detail(0)
    findings.append(_confirmed(host="new.example.com"))
    v.update(state_with(findings))
    assert v.popup_open


# -- severity / class / host surface on the row ------------------------------

def test_row_text_carries_class_host_and_severity():
    row = _row_for(_confirmed(host="beta.example.com", vuln_class="xss"))
    assert "xss" in row.text
    assert "beta.example.com" in row.text
    assert "high" in row.text


def test_missing_severity_reads_as_unknown_not_blank():
    row = _row_for(_candidate())
    assert row.severity != ""
    assert row.severity in row.text


# -- paging: never materialize more than PAGE_LIMIT, state what's hidden ----

def test_page_limit_and_hidden_count_are_honest():
    from amaterasu.agent.tui.views.findings import PAGE_LIMIT
    findings = [_confirmed(host=f"h{i}.example.com") for i in range(PAGE_LIMIT + 7)]
    v = FindingsView()
    v.update(state_with(findings))
    assert len(v.visible_rows()) == PAGE_LIMIT
    assert v.hidden_count() == 7


def test_zero_hidden_when_everything_fits():
    v = FindingsView()
    v.update(state_with([_confirmed()]))
    assert v.hidden_count() == 0


# -- theme: every style token this view introduces must be exercised --------

@pytest.mark.parametrize("style_name,glyph", [("gate_passed", "✓"), ("gate_pending", "◌")])
def test_findings_style_tokens_are_registered_and_render(style_name, glyph):
    """`theme.badge()` raises `KeyError` on an unknown `style_name` -- this
    proves both new tokens this view added are real entries in
    `theme.STYLES`, not typos that would crash the first time a candidate
    (or a confirmed finding) actually reaches the screen."""
    badge = theme.badge(style_name, glyph, "texto")
    assert glyph in badge.plain


def test_confirmed_row_badge_uses_gate_passed_style():
    row = _row_for(_confirmed())
    assert row.badge_style == "gate_passed"
    theme.badge(row.badge_style, row.badge_glyph, row.gate_label)  # must not raise


def test_candidate_row_badge_uses_gate_pending_style():
    row = _row_for(_candidate())
    assert row.badge_style == "gate_pending"
    theme.badge(row.badge_style, row.badge_glyph, row.gate_label)  # must not raise


# -- row identity survives a refresh (no clear()+rebuild) --------------------

def test_update_reuses_row_identity_for_unchanged_findings():
    findings = [_confirmed(), _candidate()]
    v = FindingsView()
    v.update(state_with(findings))
    first_pass = v.rows()
    findings.append(_confirmed(host="new.example.com"))
    v.update(state_with(findings))
    second_pass = v.rows()
    assert second_pass[0] is first_pass[0]
    assert second_pass[1] is first_pass[1]
    assert len(second_pass) == 3
