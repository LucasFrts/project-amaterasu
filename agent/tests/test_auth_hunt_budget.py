from amaterasu.agent.config import compute_auth_hunt_budget, HUNT_BUDGET_CAP


def test_zero_contexts_is_inert():
    assert compute_auth_hunt_budget(None, 0) == 0


def test_floor_at_least_one_per_context():
    assert compute_auth_hunt_budget(None, 1) >= 1
    assert compute_auth_hunt_budget(None, 3) >= 3


def test_explicit_override_honored():
    assert compute_auth_hunt_budget(7, 2) == 7
    assert compute_auth_hunt_budget(0, 5) == 0


def test_capped_for_safety():
    assert compute_auth_hunt_budget(None, 10_000) == HUNT_BUDGET_CAP
