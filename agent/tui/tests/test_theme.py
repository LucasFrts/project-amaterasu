"""Tests for the cockpit's semantic style table, badge renderer and breakpoints.

Spec §11 / Task 6. `theme.py` is importable and testable without a terminal —
no Textual App/Widget here, just pure helpers (`badge` returns a `rich.text.Text`,
which is display-agnostic and needs no running app to construct or inspect).
"""
from __future__ import annotations

import pytest

from amaterasu.agent.tui.theme import (
    STYLES,
    badge,
    breakpoint_for,
    colors_enabled,
    roster_width,
)


def test_breakpoints_match_spec_boundaries():
    assert [breakpoint_for(w) for w in (39, 40, 59, 60, 99, 100, 139, 140)] == \
           ["tiny", "narrow", "narrow", "compact", "compact", "full", "full", "wide"]


def test_roster_width_clamped():
    assert roster_width(60) == 20 and roster_width(300) == 36 and roster_width(90) == 30


def test_no_color_env_disables_color_but_keeps_glyph():
    t = badge("agent_stalled", "■", "hunt·xss", env={"NO_COLOR": "1"})
    assert "■" in t.plain and t.style == ""


def test_no_style_uses_a_raw_hex_value():
    assert not any(v.startswith("#") for v in STYLES.values())


def test_badge_with_color_enabled_applies_the_style():
    t = badge("agent_stalled", "■", "hunt·xss", env={})
    assert "■" in t.plain
    assert t.style == STYLES["agent_stalled"]


def test_badge_text_includes_glyph_and_label():
    t = badge("finding_critical", "!", "sqli on /login", env={})
    assert t.plain == "! sqli on /login"


def test_term_dumb_disables_color_but_keeps_glyph():
    t = badge("agent_stalled", "■", "hunt·xss", env={"TERM": "dumb"})
    assert "■" in t.plain and t.style == ""


def test_colors_enabled_true_by_default():
    assert colors_enabled({"TERM": "xterm-256color"}) is True


def test_colors_enabled_false_under_no_color():
    assert colors_enabled({"NO_COLOR": "1"}) is False


def test_colors_enabled_false_under_term_dumb():
    assert colors_enabled({"TERM": "dumb"}) is False


def test_styles_cover_expected_semantic_names():
    expected = {
        "phase_running",
        "agent_stalled",
        "finding_critical",
        "evidence_weak",
        "gate_denied",
        "input_empty",
    }
    assert expected.issubset(STYLES.keys())


def test_breakpoint_for_rejects_values_outside_the_defined_ranges_sanely():
    # Boundary edges and a very small/very large width stay well-typed.
    assert breakpoint_for(0) == "tiny"
    assert breakpoint_for(1000) == "wide"


def test_badge_rejects_unknown_style_name_instead_of_falling_back_silently():
    # A typo'd style name must crash, not render like a deliberate NO_COLOR
    # result (glyph + text, no color) — that shape would be indistinguishable
    # from the real thing and defeat badge() as an enforcement point.
    with pytest.raises(KeyError):
        badge("agent_stalle", "■", "hunt·xss", env={})


def test_badge_rejects_unknown_style_name_even_under_no_color():
    # The typo check must fire before the color-disabled short-circuit, so
    # a typo isn't masked just because NO_COLOR happens to be set too.
    with pytest.raises(KeyError):
        badge("agent_stalle", "■", "hunt·xss", env={"NO_COLOR": "1"})
