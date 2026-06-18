from amaterasu.agent.blackboard import Apex


def test_apex_init_and_resume(tmp_path):
    a = Apex(tmp_path / "petiko.com")
    a.state["scope"] = {"in": ["*.petiko.com"], "out": []}
    a.set_phase("recon")
    # resume: a fresh Apex on the same dir reloads state
    b = Apex(tmp_path / "petiko.com")
    assert b.state["phase"] == "recon"
    assert b.state["scope"]["in"] == ["*.petiko.com"]


def test_add_subdomain_and_intel_dedup(tmp_path):
    a = Apex(tmp_path / "t")
    a.add_subdomain("box.t.com", live=True, tech=["Grafana 8.3.0"])
    a.add_subdomain("box.t.com", live=True, tech=["Grafana 8.3.0"])     # dup
    assert len(a.state["subdomains"]) == 1
    a.add_intel({"target": "Grafana 8.3.0", "cve": "CVE-2021-43798", "skill": "lfi"})
    a.add_intel({"target": "Grafana 8.3.0", "cve": "CVE-2021-43798", "skill": "lfi"})  # dup
    assert len(a.state["intel"]) == 1


def test_add_intel_keeps_distinct_analyst_hits(tmp_path):
    # analyst hits share a target but differ by ref/source — must NOT collapse to one
    a = Apex(tmp_path / "t2")
    a.add_intel({"target": "Grafana lfi", "ref": "CVE-1", "source": "watchstack"})
    a.add_intel({"target": "Grafana lfi", "ref": "lfi-skill", "source": "arsenal"})
    a.add_intel({"target": "Grafana lfi", "ref": "CVE-1", "source": "watchstack"})  # dup
    assert len(a.state["intel"]) == 2


def test_subdomain_surface_tested_candidate_confirm(tmp_path):
    a = Apex(tmp_path / "t")
    sd = a.subdomain("box.t.com")
    sd.add_surface([{"url": "u", "param": "id", "vuln_class": "idor", "impact_tier": 2}])
    sd.add_surface([{"url": "u", "param": "id", "vuln_class": "idor", "impact_tier": 2}])  # dup
    assert len(sd.state["surface"]) == 1
    sd.mark_tested("u|id|idor")
    assert sd.is_tested("u|id|idor")
    sd.add_candidate({"vuln_class": "lfi", "url": "u2", "poc": "p"})
    sd.confirm({"vuln_class": "lfi", "severity": "high", "poc": "p", "evidence": "e"})
    assert len(sd.state["confirmed"]) == 1


def test_rollup_aggregates_confirmed(tmp_path):
    a = Apex(tmp_path / "t")
    sd = a.subdomain("box.t.com")
    sd.confirm({"vuln_class": "lfi", "severity": "high", "poc": "p"})
    sd.save()
    a.rollup()
    assert len(a.state["confirmed"]) == 1
    assert a.state["confirmed"][0]["host"] == "box.t.com"


def test_set_fingerprint_and_suspected_and_tech(tmp_path):
    from amaterasu.agent.blackboard import Apex
    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("api.t.com", live=True, tech=["nginx", "react"])
    sd = apex.subdomain("api.t.com")
    sd.set_fingerprint({"server": {"tech": ["nginx"]}, "client": {}, "js": {}})
    sd.set_suspected([{"vuln_class": "ssrf", "signal": "url param", "confidence": 0.8}])
    # reload from disk to prove persistence
    sd2 = apex.subdomain("api.t.com")
    assert sd2.state["fingerprint"]["server"]["tech"] == ["nginx"]
    assert sd2.state["suspected"][0]["vuln_class"] == "ssrf"
    assert [s for s in apex.state["subdomains"] if s["host"] == "api.t.com"][0]["tech"] == ["nginx", "react"]


def test_add_subdomain_persists_tier(tmp_path):
    a = Apex(tmp_path / "t")
    a.add_subdomain("internal.zone.net", live=True, tech=[], tier="internal")
    a.add_subdomain("core.t.com", live=True, tech=[])     # default tier
    by_host = {s["host"]: s["tier"] for s in a.state["subdomains"]}
    assert by_host["internal.zone.net"] == "internal"
    assert by_host["core.t.com"] == "core"


def test_apex_save_is_thread_safe(tmp_path):
    import json
    import threading
    a = Apex(tmp_path / "t")
    for i in range(20):
        a.add_subdomain(f"h{i}.t.com", live=True, tech=[])

    def worker(i):
        sub = next(s for s in a.state["subdomains"] if s["host"] == f"h{i}.t.com")
        sub["tech"] = [f"tech{i}"]
        a.save()

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    # file must still be valid JSON containing every thread's update
    on_disk = json.loads(a.path.read_text())
    by_host = {s["host"]: s["tech"] for s in on_disk["subdomains"]}
    for i in range(20):
        assert by_host[f"h{i}.t.com"] == [f"tech{i}"]
