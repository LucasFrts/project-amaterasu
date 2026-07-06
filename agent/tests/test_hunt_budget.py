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


def test_large_program_gets_room_for_hosts_not_flat_40():
    # 692 core hosts must not be capped to ~13 hosts' worth of leads (the old flat 40
    # starved 96% of tiktok's core hosts). At least one hunt per live host.
    b = compute_hunt_budget(None, 692)
    assert b >= 692


def test_host_signal_score_picks_max_confidence(monkeypatch):
    from amaterasu.agent import orchestrator
    monkeypatch.setattr(orchestrator.triage_mod, "deterministic_signals",
                        lambda fp: [{"confidence": 0.3}, {"confidence": 0.8}])
    assert orchestrator._host_signal_score({"any": "fp"}) == 0.8
    monkeypatch.setattr(orchestrator.triage_mod, "deterministic_signals", lambda fp: [])
    assert orchestrator._host_signal_score({}) == 0
