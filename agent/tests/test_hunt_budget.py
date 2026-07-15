from amaterasu.agent.config import compute_hunt_budget, MAX_HUNTS, HUNT_BUDGET_CAP


def test_explicit_max_hunts_is_honored_verbatim():
    assert compute_hunt_budget(3, 100) == 3
    assert compute_hunt_budget(99, 1) == 99


def test_unset_floors_at_max_hunts_for_small_programs():
    assert compute_hunt_budget(None, 0) == MAX_HUNTS
    assert compute_hunt_budget(None, 2) == MAX_HUNTS          # 2*2=4 < floor


def test_unset_scales_with_hosts():
    assert compute_hunt_budget(None, 10) == 30                # 10 * HUNT_PER_HOST(3)


def test_unset_clamps_at_cap():
    # cap clamps the per-host multiplier band (1334..4000 hosts): 2000*3=6000 -> 4000.
    # (Above ~4000 hosts the >=1-per-host floor exceeds the cap by design.)
    assert compute_hunt_budget(None, 2000) == HUNT_BUDGET_CAP


def test_budget_scales_with_ranked_surface_on_a_single_rich_host():
    # A single host with a rich mined surface must get budget well above the flat
    # 1-host floor of 8 — up to the surface cap (money-first ranking covers the wins).
    assert compute_hunt_budget(None, 1, surface_leads=20) == 20
    assert compute_hunt_budget(None, 1, surface_leads=55) == 55   # under the cap (Spec 3: 25->40->64 for reserve)
    # no seeded surface -> unchanged host-count floor (back-compat)
    assert compute_hunt_budget(None, 1, surface_leads=0) == MAX_HUNTS
    assert compute_hunt_budget(None, 1) == MAX_HUNTS
    # explicit --max-hunts still wins over a rich surface
    assert compute_hunt_budget(7, 1, surface_leads=55) == 7
    # the single-host surface term clamps at HUNT_SURFACE_BUDGET_CAP so one rich
    # host can't spend hundreds of full-depth hunts on its long tail (money-first
    # ranking means the wins are in the top slice); the multi-host band is unaffected.
    from amaterasu.agent.config import HUNT_SURFACE_BUDGET_CAP
    assert compute_hunt_budget(None, 1, surface_leads=99999) == HUNT_SURFACE_BUDGET_CAP
    assert HUNT_SURFACE_BUDGET_CAP < 99999


def test_large_program_gets_room_for_hosts_not_flat_40():
    # 692 core hosts must not be capped to ~13 hosts' worth of leads (the old flat 40
    # starved 96% of tiktok's core hosts). At least one hunt per live host.
    b = compute_hunt_budget(None, 692)
    assert b >= 692


def test_no_progress_resets_when_hunt_actually_ran():
    # The no-progress abort guards against rate-limit / empty-result spin (a provider
    # returning nothing repeatedly) — NOT against methodically clearing a rich
    # worklist. A hunt that produced a reply is coverage even with no finding, because
    # is_tested prevents same-lead re-hunts and the budget bounds the total.
    from amaterasu.agent.orchestrator import _next_no_progress
    # promoted candidate -> progress
    assert _next_no_progress(3, raw=True, cand_gain=1, pivots=0, probed=False) == 0
    # discovered new surface (pivots) -> progress
    assert _next_no_progress(3, raw=False, cand_gain=0, pivots=2, probed=False) == 0
    # probed a fresh endpoint -> coverage
    assert _next_no_progress(3, raw=False, cand_gain=0, pivots=0, probed=True) == 0
    # hunt RAN but found nothing (clean probe of a distinct endpoint) -> coverage, reset
    assert _next_no_progress(3, raw=True, cand_gain=0, pivots=0, probed=False) == 0
    # genuinely empty hunt (no reply at all — provider spin) -> increment toward abort
    assert _next_no_progress(3, raw=False, cand_gain=0, pivots=0, probed=False) == 4


def test_surface_budget_cap_admits_reserve():
    # PB2b: the cap must be raised 40->64 to admit the high-value coverage reserve.
    # 40 units were consumed serving ~20 classes once + depth, leaving no room for the
    # new 3-slot reserve to run. 64 admits it without doubling cost.
    from amaterasu.agent.config import HUNT_SURFACE_BUDGET_CAP
    assert HUNT_SURFACE_BUDGET_CAP == 64
    # a 228-lead surface is clamped to the cap, not the old 40
    assert compute_hunt_budget(None, live_hosts=1, surface_leads=228) == 64


def test_host_signal_score_picks_max_confidence(monkeypatch):
    from amaterasu.agent import orchestrator
    monkeypatch.setattr(orchestrator.triage_mod, "deterministic_signals",
                        lambda fp: [{"confidence": 0.3}, {"confidence": 0.8}])
    assert orchestrator._host_signal_score({"any": "fp"}) == 0.8
    monkeypatch.setattr(orchestrator.triage_mod, "deterministic_signals", lambda fp: [])
    assert orchestrator._host_signal_score({}) == 0
