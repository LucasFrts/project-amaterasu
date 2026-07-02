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


# --- sector-intel wiring tests ---

def test_run_triage_injects_sector_pointer_on_hit():
    # "Cerner" is a healthcare EHR tech token; "hospital" + "patient" are context keywords.
    # detect_sector returns healthcare at conf=0.9 (tech+ctx both hit).
    fp = {"server": {"tech": ["Cerner"], "cve": []}, "client": {}, "js": {}}
    provider = FakeProvider(['[]'])
    out = run_triage("portal.t.com", fp, in_scope=["*.t.com"], provider=provider,
                     context_text="regional hospital patient portal")
    # The RAG pointer must appear in the triage prompt
    assert 'rag_search "healthcare sector baseline"' in provider.calls[0]
    # SECTOR line header must be present
    assert "SECTOR (detected" in provider.calls[0]
    # Advisory entry must be appended to the merged-signal list
    advisory = [s for s in out if s.get("vuln_class") == "sector-intel"]
    assert advisory, "expected sector-intel advisory in output"
    assert advisory[0]["signal"] == "healthcare"
    assert advisory[0]["confidence"] >= 0.4


def test_run_triage_no_sector_when_no_match_or_no_context():
    # "nginx" is not a sector tech token; default context_text="" has no sector keywords.
    fp = {"server": {"tech": ["nginx"], "cve": []}, "client": {}, "js": {}}
    provider = FakeProvider(['[]'])
    out = run_triage("api.t.com", fp, in_scope=["*.t.com"], provider=provider)
    # no SECTOR line in prompt
    assert "SECTOR (detected" not in provider.calls[0]
    # no sector-intel advisory in output
    assert not [s for s in out if s.get("vuln_class") == "sector-intel"]


# --- CVE lead block injection tests ---

def test_run_triage_injects_cve_leads_block():
    fp = {"server": {"tech": ["DbGate"]}, "client": {}, "js": {"endpoints": []}}
    prov = FakeProvider(['[]'])
    block = "[confirmed-version] CVE-2026-48017 | dbgate@7.1.8 | HIGH 8.8 | RCE | PoC: https://poc.example"
    run_triage("db.t.com", fp, in_scope=["*.t.com"], provider=prov, cve_leads=block)
    assert "KNOWN-STACK CVEs" in prov.calls[0]
    assert "CVE-2026-48017" in prov.calls[0]


def test_run_triage_no_cve_block_by_default():
    fp = {"server": {"tech": ["nginx"]}, "client": {}, "js": {"endpoints": []}}
    prov = FakeProvider(['[]'])
    run_triage("api.t.com", fp, in_scope=["*.t.com"], provider=prov)  # cve_leads="" default
    assert "KNOWN-STACK CVEs" not in prov.calls[0]


def test_run_triage_caps_request_count_in_prompt():
    fp = {"server": {"tech": ["nginx"], "cve": []}, "client": {}, "js": {}}
    provider = FakeProvider(['[]'])
    run_triage("api.t.com", fp, in_scope=["*.t.com"], provider=provider)
    assert "AT MOST 2 HTTP requests" in provider.calls[0]
