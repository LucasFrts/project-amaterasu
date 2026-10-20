"""Task 6 — the per-lead hunt body carries the KB TECHNIQUE block."""
from amaterasu.agent.orchestrator import _hunt_body


def test_hunt_body_includes_technique_block_for_covered_class():
    item = {"vuln_class": "idor", "url": "https://x/api/users/1", "param": "id"}
    body = _hunt_body(item, fingerprint={})
    assert "TECHNIQUE KB" in body
    assert "SUCCESS ORACLE" in body
    assert "arjun" in body            # EXPOSED recommend-set for idor


def test_hunt_body_unchanged_for_uncovered_class():
    # business-logic is canonical but has no KB entry -> no block injected.
    item = {"vuln_class": "business-logic", "url": "https://x/account", "param": "token"}
    body = _hunt_body(item, fingerprint={})
    assert "TECHNIQUE KB" not in body
