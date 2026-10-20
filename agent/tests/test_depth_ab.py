"""Wave B: depth-over-breadth A/B — arm switch, converter depth, surface gate.

Arm A must be a byte-for-byte no-op (the baseline control); arm B narrows the
wave, floors converter depth, and arms the adaptive surface gate.
"""
import importlib

import pytest

from amaterasu.agent import config
from amaterasu.agent.surface_gate import SurfaceGate


@pytest.fixture
def arm(monkeypatch):
    def _set(value):
        monkeypatch.setenv("AMATERASU_DEPTH_AB_ARM", value)
    return _set


# --- arm selection -----------------------------------------------------------

def test_default_arm_is_A(monkeypatch):
    monkeypatch.delenv("AMATERASU_DEPTH_AB_ARM", raising=False)
    assert config.depth_ab_arm() == "A"


def test_arm_env_selects_B(arm):
    arm("B")
    assert config.depth_ab_arm() == "B"
    arm("b")                                  # case-insensitive
    assert config.depth_ab_arm() == "B"


def test_unknown_arm_falls_back_to_A(arm):
    arm("Z")
    assert config.depth_ab_arm() == "A"


# --- wave width --------------------------------------------------------------

def test_effective_width_arm_A_is_baseline(monkeypatch):
    monkeypatch.delenv("AMATERASU_DEPTH_AB_ARM", raising=False)
    assert config.effective_wave_width() == config.HUNT_WAVE_WIDTH == 4


def test_effective_width_arm_B_is_three(arm):
    arm("B")
    assert config.effective_wave_width() == 3        # narrower, still breadth (not 2)


# --- converter depth floor ---------------------------------------------------

def test_converter_lap_cap_none_under_arm_A(arm):
    arm("A")
    assert config.converter_lead_lap_cap("sqli") is None
    assert config.converter_lead_lap_cap("xss") is None


def test_converter_lap_cap_arm_B_only_for_converters(arm):
    arm("B")
    assert config.converter_lead_lap_cap("sqli") == config.CONVERTER_LEAD_LAP_CAP
    assert config.converter_lead_lap_cap("idor") == config.CONVERTER_LEAD_LAP_CAP
    assert config.converter_lead_lap_cap("account-takeover") == config.CONVERTER_LEAD_LAP_CAP
    # a non-converter class is unchanged even under arm B
    assert config.converter_lead_lap_cap("xss") is None


def test_converter_lap_cap_normalizes_alias(arm):
    arm("B")
    # ATO alias + info-disclosure long form resolve to converter canonicals
    assert config.converter_lead_lap_cap("ato") == config.CONVERTER_LEAD_LAP_CAP
    assert config.converter_lead_lap_cap("information-disclosure") == config.CONVERTER_LEAD_LAP_CAP


def test_converter_max_turns_floor(arm):
    arm("B")
    # a converter lead below the floor is raised; above it is left alone
    assert config.converter_max_turns("sqli", 20) == config.CONVERTER_MIN_MAX_TURNS
    assert config.converter_max_turns("sqli", 40) == 40
    # non-converter untouched
    assert config.converter_max_turns("xss", 20) == 20


def test_converter_max_turns_noop_under_arm_A(arm):
    arm("A")
    assert config.converter_max_turns("sqli", 20) == 20


# --- surface gate ------------------------------------------------------------

def test_gate_marks_dead_after_consecutive_misses():
    g = SurfaceGate(dead_after=3)
    for _ in range(2):
        g.record("h1", "sqli", surface_reached=False)
    assert not g.is_dead("h1", "sqli")       # 2 < 3
    g.record("h1", "sqli", surface_reached=False)
    assert g.is_dead("h1", "sqli")           # 3 -> dead


def test_gate_reset_on_surface_reached():
    g = SurfaceGate(dead_after=3)
    g.record("h1", "sqli", surface_reached=False)
    g.record("h1", "sqli", surface_reached=False)
    g.record("h1", "sqli", surface_reached=True)     # reset
    g.record("h1", "sqli", surface_reached=False)
    assert not g.is_dead("h1", "sqli")       # streak restarted at 1


def test_gate_candidate_counts_as_hit():
    g = SurfaceGate(dead_after=2)
    g.record("h1", "idor", surface_reached=False)
    g.record("h1", "idor", surface_reached=False, had_candidate=True)   # promoted -> reset
    assert not g.is_dead("h1", "idor")


def test_gate_is_per_host_and_per_class():
    g = SurfaceGate(dead_after=2)
    g.record("h1", "sqli", surface_reached=False)
    g.record("h1", "sqli", surface_reached=False)
    assert g.is_dead("h1", "sqli")
    assert not g.is_dead("h2", "sqli")       # other host unaffected
    assert not g.is_dead("h1", "xss")        # other class unaffected


def test_gate_normalizes_class_spelling():
    g = SurfaceGate(dead_after=2)
    g.record("h1", "info_disclosure", surface_reached=False)
    g.record("h1", "information-disclosure", surface_reached=False)
    # both spellings canonicalize to info-disclosure -> same counter -> dead
    assert g.is_dead("h1", "info-disclosure")
