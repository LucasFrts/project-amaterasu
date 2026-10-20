"""Task 4 — source-grounded leads are exempt from the unreachable-streak and, via
it, from the host quota demotion. A config-gated source lead probed blind looks
unreachable by construction; it must not starve the host it was mined for."""
from __future__ import annotations

from amaterasu.agent.orchestrator import _next_unreachable
from amaterasu.agent.config import UNREACHABLE_SURFACE_CAP


def test_source_grounded_miss_no_streak():
    assert _next_unreachable(3, surface_reached=False, source_grounded=True) == 3
    # regression: a normal (non-source) miss still increments
    assert _next_unreachable(3, surface_reached=False) == 4


def test_source_grounded_reset_on_reach():
    assert _next_unreachable(5, surface_reached=True, source_grounded=True) == 0
    assert _next_unreachable(5, surface_reached=True) == 0


def test_quota_not_demoted_for_source_lead():
    # A run of source-grounded misses never climbs the streak, so it never hits
    # UNREACHABLE_SURFACE_CAP and the demotion (unreachable % CAP == 0) never fires.
    streak = 0
    for _ in range(UNREACHABLE_SURFACE_CAP * 3):
        streak = _next_unreachable(streak, surface_reached=False, source_grounded=True)
    assert streak == 0
    # whereas normal misses reach the cap and would trigger demotion
    streak = 0
    for _ in range(UNREACHABLE_SURFACE_CAP):
        streak = _next_unreachable(streak, surface_reached=False)
    assert streak == UNREACHABLE_SURFACE_CAP
