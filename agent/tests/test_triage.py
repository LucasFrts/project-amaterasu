from amaterasu.agent.triage import deterministic_signals, merge_suspected, run_triage
from amaterasu.agent.provider import FakeProvider


def test_deterministic_signals_from_fingerprint():
    fp = {"server": {"tech": ["nginx"], "cve": []}, "client": {}, "js": {}}
    sigs = deterministic_signals(fp)
    assert any(s["vuln_class"] == "ssrf" for s in sigs)


def test_merge_dedups_and_takes_max_confidence():
    det = [{"vuln_class": "ssrf", "signal": "tech nginx", "confidence": 0.4, "evidence": ""}]
    agent = [{"vuln_class": "ssrf", "signal": "url param reflected", "confidence": 0.8, "evidence": "GET ..."},
             {"vuln_class": "idor", "signal": "/api/users/1", "confidence": 0.6, "evidence": ""}]
    merged = merge_suspected(det, agent)
    ssrf = [s for s in merged if s["vuln_class"] == "ssrf"][0]
    assert ssrf["confidence"] == 0.8                  # max, agent's richer signal kept
    assert merged[0]["confidence"] >= merged[-1]["confidence"]   # sorted desc
    assert {s["vuln_class"] for s in merged} == {"ssrf", "idor"}


def test_run_triage_merges_agent_reply():
    fp = {"server": {"tech": ["nginx"], "cve": []}, "client": {}, "js": {}}
    provider = FakeProvider(['t ```json\n[{"vuln_class":"idor","signal":"/api/users/1","confidence":0.7,"evidence":"GET /api/users/2 -> 200"}]\n```'])
    out = run_triage("api.t.com", fp, in_scope=["*.t.com"], provider=provider)
    classes = {s["vuln_class"] for s in out}
    assert "idor" in classes and "ssrf" in classes    # agent + deterministic
    # triage agent prompt carried the persona
    assert "AGENT PERSONA (triage)" in provider.calls[0]


def test_run_triage_tolerates_bad_agent_reply():
    fp = {"server": {"tech": ["nginx"], "cve": []}, "client": {}, "js": {}}
    provider = FakeProvider(['no json here'])
    out = run_triage("api.t.com", fp, in_scope=["*.t.com"], provider=provider)
    assert any(s["vuln_class"] == "ssrf" for s in out)   # falls back to deterministic only
