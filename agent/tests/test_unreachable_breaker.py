"""2026-09-01 stripchat run: 32 of 40 hunt verdicts recorded surface_reached=False
and payloads_tried=[] — every authed request was 403'd at the transport (Cloudflare
refused the rotating egress exit), so the budget was spent on hunts that never tested
anything, and the run ended budget_exhausted with 1330 leads unhunted.

The streak is TELEMETRY, not a control-flow abort: `surface_reached` also reads
False for a hunt that cleared an endpoint without recording a probe, so stopping a
host on it would abandon a rich worklist mid-coverage."""
from amaterasu.agent import config
from amaterasu.agent.orchestrator import _next_unreachable


def test_unreachable_streak_grows_when_the_surface_is_never_reached():
    n = 0
    for _ in range(4):
        n = _next_unreachable(n, surface_reached=False)
    assert n == 4


def test_one_reached_surface_resets_the_streak():
    n = _next_unreachable(3, surface_reached=True)
    assert n == 0


def test_cap_is_a_small_positive_budget_guard():
    assert 1 <= config.UNREACHABLE_SURFACE_CAP <= 20


def test_cap_reports_well_before_a_run_burns_its_budget():
    """The observed run wasted 32 unreachable hunts; the signal must fire far sooner."""
    assert config.UNREACHABLE_SURFACE_CAP < 32
