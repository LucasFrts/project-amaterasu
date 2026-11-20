"""mass_assign_arm + its wiring into impact_validation._run / impact_check.

The arm fires ONLY when the candidate carries a battery-detected escalation
descriptor (`cand['escalation']`). It builds the escalate_fn (the owner's-own-object
minimal-write) and runs mass_assign_differential, leading the verdict list on a
strong confirm.
"""
from amaterasu.agent import impact_validation as iv


class _Gate:
    def allows(self, _url):
        return True


def _identity(name="eval-user-a"):
    return {"name": name, "headers": {"Cookie": "session=own"}, "origin_apex": "h.t"}


def _esc_cand(vuln_class="privilege-escalation"):
    return {"vuln_class": vuln_class, "url": "https://h.t/api/users/me", "method": "GET",
            "escalation": {"field": "role", "value": "admin", "method": "PATCH"}}


def _temporal_send():
    """PATCH = the escalating write (accepted, flips state). GET = the privileged
    read: denied (403) before escalation, privileged (200) after."""
    state = {"escalated": False}

    def send(method, url, headers, body):
        if method == "PATCH":
            state["escalated"] = True
            return {"status": 200, "headers": {}, "body": '{"ok":true}'}
        if state["escalated"]:
            return {"status": 200, "headers": {}, "body": '{"users":["a","b"],"role":"admin"}'}
        return {"status": 403, "headers": {}, "body": "forbidden"}

    return send


def test_arm_confirms_strong_with_escalation_descriptor():
    cand = _esc_cand()
    instance = iv._build_instance(cand)
    top = iv.mass_assign_arm(cand, instance, _identity(),
                             scope_gate=_Gate(), send_fn=_temporal_send())
    assert top is not None
    assert top["confidence"] == "strong"
    assert top["vuln_class"] == "mass-assignment"


def test_arm_skips_without_escalation_descriptor():
    cand = {"vuln_class": "privilege-escalation", "url": "https://h.t/api/users/me"}
    instance = iv._build_instance(cand)
    # a generic authz lead must NOT trigger a speculative privileged-field write
    assert iv.mass_assign_arm(cand, instance, _identity(),
                              scope_gate=_Gate(), send_fn=_temporal_send()) is None


def test_arm_write_instance_defaults_to_json_patch():
    cand = _esc_cand()
    wi = iv._mass_assign_write_instance(iv._build_instance(cand), cand["escalation"])
    assert wi["method"] == "PATCH"
    assert '"role"' in wi["body"] and '"admin"' in wi["body"]
    assert wi["headers"]["Content-Type"] == "application/json"


def test_impact_check_leads_with_mass_assign_strong():
    cand = _esc_cand()
    res = iv.impact_check(cand, theory=None,
                          identities=[_identity("a"), _identity("b")],
                          scope_gate=_Gate(), send_fn=_temporal_send())
    assert res is not None and res["ran"]
    assert res["mass_assign"] is not None
    assert (res["top"] or {}).get("vuln_class") == "mass-assignment"
    assert res["top"]["confidence"] == "strong"


def test_impact_check_no_escalation_no_mass_assign():
    cand = {"vuln_class": "idor", "url": "https://h.t/api/users/1", "method": "GET"}

    def send(method, url, headers, body):
        return {"status": 200, "headers": {}, "body": "own data only"}
    res = iv.impact_check(cand, theory=None,
                          identities=[_identity("a"), _identity("b")],
                          scope_gate=_Gate(), send_fn=send)
    assert res is not None
    assert res.get("mass_assign") is None


# --- _mass_assign_leads: battery IIV hit -> mass-assign authz candidate -----

def test_mass_assign_leads_from_iiv_hit():
    from types import SimpleNamespace
    from amaterasu.agent import orchestrator as orch
    results = [
        {"scenario_id": "iiv-privileged-field#role", "endpoint_url": "https://h.t/api/users/me",
         "request": {"method": "POST", "url": "https://h.t/api/users/me?x=1"},
         "oracle": SimpleNamespace(tier="weak", evidence={"field": "role", "injected_value": "admin"})},
        {"scenario_id": "sqli-error", "endpoint_url": "https://h.t/s",
         "request": {"method": "GET", "url": "https://h.t/s"},
         "oracle": SimpleNamespace(tier="strong", evidence={})},  # not a mass-assign row
    ]
    leads = orch._mass_assign_leads(results)
    assert len(leads) == 1
    lead = leads[0]
    assert lead["vuln_class"] == "privilege-escalation"
    assert lead["escalation"] == {"field": "role", "value": "admin",
                                  "method": "POST", "url": "https://h.t/api/users/me"}
    assert lead["source"] == "battery-mass-assign"


def test_mass_assign_leads_dedup_and_skip_no_field():
    from types import SimpleNamespace
    from amaterasu.agent import orchestrator as orch
    results = [
        {"scenario_id": "iiv-privileged-field#role", "endpoint_url": "https://h.t/u",
         "request": {"method": "POST", "url": "https://h.t/u"},
         "oracle": SimpleNamespace(tier="weak", evidence={"field": "role", "injected_value": "admin"})},
        {"scenario_id": "iiv-privileged-field#role", "endpoint_url": "https://h.t/u",  # dup (url,field)
         "request": {"method": "POST", "url": "https://h.t/u"},
         "oracle": SimpleNamespace(tier="weak", evidence={"field": "role", "injected_value": "admin"})},
        {"scenario_id": "iiv-privileged-field#x", "endpoint_url": "https://h.t/u",
         "request": {"method": "POST", "url": "https://h.t/u"},
         "oracle": SimpleNamespace(tier="weak", evidence={"why": "accepted-no-field-to-verify"})},  # no field
    ]
    leads = orch._mass_assign_leads(results)
    assert len(leads) == 1
