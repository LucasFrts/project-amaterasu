from amaterasu.agent import orchestrator as orch
from amaterasu.agent.blackboard import Apex


def _apex(tmp_path, staged=None, signals=None):
    apex = Apex(tmp_path / "apex")
    apex.add_subdomain("h", live=True, tech=[])
    sd = apex.subdomain("h")
    sd.state["battery"] = {"staged_candidates": staged or [], "signals": signals or [],
                           "confirmed_classes": [], "cleared_classes": [], "results": []}
    sd.save()
    return apex


def test_bridge_validates_staged_candidate(tmp_path):
    apex = _apex(tmp_path, staged=[{"vuln_class": "xss", "url": "http://h/s?q=1",
                                    "battery_evidence": {"tier": "strong", "otype": "reflection"}}])
    sd = apex.subdomain("h")
    calls = []

    def fake_validate(cand, *, sd, identities, battery_evidence, **kw):
        calls.append((cand["vuln_class"], battery_evidence))
        return True

    summary = orch._battery_bridge(sd, validate_fn=fake_validate, identities=["id"])
    assert summary["validated"] == 1 and summary["confirmed"] == 1
    assert calls[0][1]["otype"] == "reflection"
    assert "xss" in summary["depth_capped_classes"]


def test_bridge_depth_caps_confirmed_class(tmp_path):
    apex = _apex(tmp_path, staged=[{"vuln_class": "sqli", "url": "u",
                                    "battery_evidence": {"tier": "strong"}}])
    sd = apex.subdomain("h")
    orch._battery_bridge(sd, validate_fn=lambda *a, **k: True, identities=["id"])
    assert "sqli" in apex.subdomain("h").state["battery"]["depth_capped_classes"]


def test_bridge_empty_brief_noops(tmp_path):
    apex = _apex(tmp_path)
    sd = apex.subdomain("h")
    summary = orch._battery_bridge(sd, validate_fn=lambda *a, **k: True, identities=["id"])
    assert summary == {"validated": 0, "confirmed": 0,
                       "depth_capped_classes": [], "signals_promoted": 0}


def test_confirmed_class_lead_is_hunted_as_escalation_not_skipped():
    brief = {"staged_candidates": [
        {"vuln_class": "xss", "url": "http://h/s?q=1",
         "battery_evidence": {"tier": "strong", "otype": "reflection"}}]}
    ev = orch._battery_escalation("xss", {"xss"}, brief)
    assert ev is not None and ev["otype"] == "reflection"


def test_unconfirmed_class_gets_no_escalation_block():
    brief = {"staged_candidates": [
        {"vuln_class": "xss", "url": "http://h/s?q=1",
         "battery_evidence": {"tier": "strong", "otype": "reflection"}}]}
    assert orch._battery_escalation("sqli", {"xss"}, brief) is None


def test_escalation_none_when_class_not_capped_even_with_empty_capped_set():
    assert orch._battery_escalation("xss", set(), {}) is None


def test_hunt_body_carries_escalation_instruction():
    body = orch._hunt_body(item={"escalate": True,
                                 "battery_evidence": {"otype": "reflection"},
                                 "vuln_class": "xss", "url": "https://h/a"})
    assert "escalat" in body.lower()


def test_hunt_body_omits_escalation_block_when_not_escalating():
    body = orch._hunt_body(item={"vuln_class": "xss", "url": "https://h/a"})
    assert "battery escalation" not in body.lower()


def test_bridge_skips_authz_without_identities(tmp_path):
    apex = _apex(tmp_path, staged=[
        {"vuln_class": "idor", "url": "u", "battery_evidence": {}},
        {"vuln_class": "xss", "url": "u2", "battery_evidence": {}}])
    sd = apex.subdomain("h")
    seen = []

    def fake_validate(cand, *, sd, identities, battery_evidence, **kw):
        seen.append(cand["vuln_class"])
        return False

    summary = orch._battery_bridge(sd, validate_fn=fake_validate, identities=None)
    assert "idor" not in seen  # authz skipped without a session
    assert "xss" in seen
    assert summary["validated"] == 1
