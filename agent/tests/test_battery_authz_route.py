from amaterasu.agent import orchestrator as orch


def test_route_skips_without_identities():
    calls = []

    def skip(cand, *, identities, send_fn):
        return "no_identities"

    def impact(*a, **k):
        calls.append(1)
        return None

    out = orch._route_authz_leads([{"vuln_class": "idor", "url": "u"}], theory=None,
                                  identities=None, scope_gate=None, send_fn=None,
                                  impact_fn=impact, skip_fn=skip)
    assert out == [] and calls == []  # impact_check never called when skipped


def test_route_strong_verdict_stages_candidate():
    def skip(cand, *, identities, send_fn):
        return None

    def impact(cand, *, theory, identities, scope_gate, send_fn):
        return {"ran": True, "top": {"vuln_class": "idor", "confidence": "strong",
                                     "why": "cross-user object leak"}}

    out = orch._route_authz_leads([{"vuln_class": "idor", "url": "http://h/u/1"}],
                                  theory=None, identities=["id"], scope_gate=None,
                                  send_fn=lambda *a: None, impact_fn=impact, skip_fn=skip)
    assert len(out) == 1
    assert out[0]["vuln_class"] == "idor"
    assert out[0]["battery_evidence"]["tier"] == "strong"
    assert out[0]["battery_evidence"]["otype"] == "authz-replay"


def test_route_weak_verdict_not_staged():
    def skip(cand, *, identities, send_fn):
        return None

    def impact(cand, *, theory, identities, scope_gate, send_fn):
        return {"ran": True, "top": {"vuln_class": "idor", "confidence": "weak"}}

    out = orch._route_authz_leads([{"vuln_class": "idor", "url": "u"}], theory=None,
                                  identities=["id"], scope_gate=None,
                                  send_fn=lambda *a: None, impact_fn=impact, skip_fn=skip)
    assert out == []  # only strong replay verdicts stage
