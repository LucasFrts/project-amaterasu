from amaterasu.agent.triage import deterministic_signals, merge_suspected, run_triage, run_triage_batch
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


def test_merge_handles_list_valued_vuln_class():
    """A triage agent that answers with a LIST for vuln_class must not crash the run.

    Live trip.com run 2026-09-02 died at triage with
    `TypeError: unhashable type: 'list'` — the reply carried
    {"vuln_class": ["sqli", "idor"], ...} and merge_suspected used it as a dict key.
    """
    det = [{"vuln_class": "ssrf", "signal": "tech nginx", "confidence": 0.4, "evidence": ""}]
    agent = [{"vuln_class": ["sqli", "idor"], "signal": "two classes", "confidence": 0.7,
              "evidence": "GET /x?id=1"}]
    merged = merge_suspected(det, agent)
    classes = {s["vuln_class"] for s in merged}
    assert classes == {"ssrf", "sqli", "idor"}        # list fanned out, nothing dropped
    assert all(isinstance(s["vuln_class"], str) for s in merged)
    sqli = [s for s in merged if s["vuln_class"] == "sqli"][0]
    assert sqli["confidence"] == 0.7 and sqli["signal"] == "two classes"


def test_merge_drops_unusable_vuln_class():
    merged = merge_suspected([], [{"vuln_class": None, "confidence": 0.9},
                                  {"vuln_class": [], "confidence": 0.9},
                                  {"vuln_class": "xss", "confidence": 0.5}])
    assert [s["vuln_class"] for s in merged] == ["xss"]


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


# --- batch triage tests ---

def test_run_triage_batch_merges_per_host():
    fp_a = {"server": {"tech": ["nginx"], "cve": []}, "client": {}, "js": {}}
    fp_b = {"server": {"tech": ["nginx"], "cve": []}, "client": {}, "js": {}}
    provider = FakeProvider(['t ```json\n'
        '[{"host": "a.t.com", "suspected": '
        '[{"vuln_class":"idor","signal":"/api/u/1","confidence":0.7,"evidence":"GET /api/u/2 -> 200"}]},'
        '{"host": "b.t.com", "suspected": []}]\n```'])
    out = run_triage_batch(
        [{"host": "a.t.com", "fp": fp_a, "cve_leads": ""},
         {"host": "b.t.com", "fp": fp_b, "cve_leads": ""}],
        in_scope=["*.t.com"], provider=provider)
    assert set(out.keys()) == {"a.t.com", "b.t.com"}
    a_classes = {s["vuln_class"] for s in out["a.t.com"]}
    assert "idor" in a_classes and "ssrf" in a_classes   # agent + deterministic (nginx)
    b_classes = {s["vuln_class"] for s in out["b.t.com"]}
    assert "ssrf" in b_classes                            # deterministic only, no agent contribution
    # the batch prompt carried the persona and both hosts
    assert "AGENT PERSONA (triage_batch)" in provider.calls[0]
    assert "a.t.com" in provider.calls[0] and "b.t.com" in provider.calls[0]


def test_run_triage_batch_host_missing_from_reply_falls_back_to_deterministic():
    fp_a = {"server": {"tech": ["nginx"], "cve": []}, "client": {}, "js": {}}
    fp_b = {"server": {"tech": ["nginx"], "cve": []}, "client": {}, "js": {}}
    # agent reply only covers a.t.com — b.t.com is silently missing
    provider = FakeProvider(['t ```json\n'
        '[{"host": "a.t.com", "suspected": '
        '[{"vuln_class":"idor","signal":"x","confidence":0.7,"evidence":"y"}]}]\n```'])
    out = run_triage_batch(
        [{"host": "a.t.com", "fp": fp_a, "cve_leads": ""},
         {"host": "b.t.com", "fp": fp_b, "cve_leads": ""}],
        in_scope=["*.t.com"], provider=provider)
    assert {"a.t.com", "b.t.com"} == set(out.keys())      # both hosts still present
    assert any(s["vuln_class"] == "idor" for s in out["a.t.com"])
    assert any(s["vuln_class"] == "ssrf" for s in out["b.t.com"])   # deterministic fallback
    assert not any(s["vuln_class"] == "idor" for s in out["b.t.com"])  # no agent contribution


def test_run_triage_batch_malformed_reply_falls_back_for_every_host():
    fp_a = {"server": {"tech": ["nginx"], "cve": []}, "client": {}, "js": {}}
    fp_b = {"server": {"tech": ["nginx"], "cve": []}, "client": {}, "js": {}}
    provider = FakeProvider(['no json here'])
    out = run_triage_batch(
        [{"host": "a.t.com", "fp": fp_a, "cve_leads": ""},
         {"host": "b.t.com", "fp": fp_b, "cve_leads": ""}],
        in_scope=["*.t.com"], provider=provider)
    assert any(s["vuln_class"] == "ssrf" for s in out["a.t.com"])
    assert any(s["vuln_class"] == "ssrf" for s in out["b.t.com"])


def test_run_triage_batch_sector_advisory_still_per_host():
    fp = {"server": {"tech": ["Cerner"], "cve": []}, "client": {}, "js": {}}
    provider = FakeProvider(['[]'])
    out = run_triage_batch(
        [{"host": "portal.t.com", "fp": fp, "cve_leads": ""}],
        in_scope=["*.t.com"], provider=provider,
        context_text="regional hospital patient portal")
    advisory = [s for s in out["portal.t.com"] if s.get("vuln_class") == "sector-intel"]
    assert advisory, "expected sector-intel advisory in batch output"
    assert advisory[0]["signal"] == "healthcare"


def test_run_triage_batch_provider_exception_falls_back_to_deterministic():
    # A transient provider failure (timeout, connection drop) must not raise
    # out of run_triage_batch -- it would crash the whole orchestrator run.
    class _RaisingProvider:
        def complete(self, *a, **k):
            raise TimeoutError("timed out")

    fp = {"server": {"tech": ["nginx"], "cve": []}, "client": {}, "js": {}}
    out = run_triage_batch(
        [{"host": "a.t.com", "fp": fp, "cve_leads": ""}],
        in_scope=["*.t.com"], provider=_RaisingProvider())
    assert any(s["vuln_class"] == "ssrf" for s in out["a.t.com"])


# --- js-heavy-route (Lightpanda endpoint-liveness) wiring tests -----------

class _FakeProbeBackend:
    """Minimal BrowserBackend stub for endpoint_liveness_batch wiring tests."""
    def __init__(self, dom_by_url=None):
        self.dom_by_url = dom_by_url or {}
        self.navigated = []
        self.closed = False
        self._current = None

    def navigate(self, url):
        self.navigated.append(url)
        self._current = url

    def snapshot_dom(self):
        return self.dom_by_url.get(self._current, "")

    def evaluate(self, script):
        return False

    def current_url(self):
        return self._current or ""

    def click(self, uid):
        raise NotImplementedError

    def set_cookies(self, cookies, domain):
        return 0

    def observe_network(self, since=None):
        return []

    def get_request(self, ref):
        return {}

    def close(self):
        self.closed = True


def _probe_factory(backend):
    calls = {"n": 0}

    def factory():
        calls["n"] += 1
        return backend
    factory.calls = calls
    return factory


def test_run_triage_probes_js_heavy_routes_when_fp_flagged_spa():
    fp = {"server": {"tech": ["nginx"], "cve": [], "is_spa": True},
          "client": {}, "js": {"endpoints": ["https://h.test/a", "https://h.test/b"]}}
    backend = _FakeProbeBackend(dom_by_url={
        "https://h.test/a": "A\n" + "z" * 100,
        "https://h.test/b": "B\n" + "z" * 100,
    })
    factory = _probe_factory(backend)
    provider = FakeProvider(['[]'])
    out = run_triage("h.test", fp, in_scope=["*.h.test"], provider=provider,
                     backend_factory=factory)
    assert factory.calls["n"] == 1        # one shared probe session
    hints = [s for s in out if s["vuln_class"] == "js-heavy-route"]
    assert hints, "expected a js-heavy-route advisory signal"
    assert hints[0]["confidence"] < 0.5    # weak/advisory, never the loudest signal


def test_run_triage_skips_js_heavy_probe_when_fp_not_flagged_spa():
    fp = {"server": {"tech": ["nginx"], "cve": [], "is_spa": False},
          "client": {}, "js": {"endpoints": ["https://h.test/a", "https://h.test/b"]}}
    backend = _FakeProbeBackend()
    factory = _probe_factory(backend)
    provider = FakeProvider(['[]'])
    out = run_triage("h.test", fp, in_scope=["*.h.test"], provider=provider,
                     backend_factory=factory)
    assert factory.calls["n"] == 0
    assert not [s for s in out if s["vuln_class"] == "js-heavy-route"]


def test_run_triage_skips_js_heavy_probe_with_fewer_than_two_endpoints():
    fp = {"server": {"tech": ["nginx"], "cve": [], "is_spa": True},
          "client": {}, "js": {"endpoints": ["https://h.test/a"]}}
    factory = _probe_factory(_FakeProbeBackend())
    provider = FakeProvider(['[]'])
    run_triage("h.test", fp, in_scope=["*.h.test"], provider=provider,
              backend_factory=factory)
    assert factory.calls["n"] == 0


def test_run_triage_js_heavy_probe_failure_degrades_without_crashing():
    fp = {"server": {"tech": ["nginx"], "cve": [], "is_spa": True},
          "client": {}, "js": {"endpoints": ["https://h.test/a", "https://h.test/b"]}}
    def factory():
        raise RuntimeError("no quota")
    provider = FakeProvider(['[]'])
    out = run_triage("h.test", fp, in_scope=["*.h.test"], provider=provider,
                     backend_factory=factory)
    assert not [s for s in out if s["vuln_class"] == "js-heavy-route"]
    assert any(s["vuln_class"] == "ssrf" for s in out)   # rest of triage unaffected


def test_run_triage_batch_probes_js_heavy_routes_per_host():
    fp_a = {"server": {"tech": ["nginx"], "cve": [], "is_spa": True},
            "client": {}, "js": {"endpoints": ["https://a.t.com/x", "https://a.t.com/y"]}}
    fp_b = {"server": {"tech": ["nginx"], "cve": [], "is_spa": False},
            "client": {}, "js": {"endpoints": ["https://b.t.com/x", "https://b.t.com/y"]}}
    backend = _FakeProbeBackend(dom_by_url={
        "https://a.t.com/x": "X\n" + "z" * 100,
        "https://a.t.com/y": "Y\n" + "z" * 100,
    })
    factory = _probe_factory(backend)
    provider = FakeProvider(['[]'])
    out = run_triage_batch(
        [{"host": "a.t.com", "fp": fp_a, "cve_leads": ""},
         {"host": "b.t.com", "fp": fp_b, "cve_leads": ""}],
        in_scope=["*.t.com"], provider=provider, backend_factory=factory)
    assert factory.calls["n"] == 1   # only a.t.com (is_spa) triggers a probe session
    assert any(s["vuln_class"] == "js-heavy-route" for s in out["a.t.com"])
    assert not any(s["vuln_class"] == "js-heavy-route" for s in out["b.t.com"])


def test_run_triage_batch_uses_batch_max_turns():
    from amaterasu.agent.config import TRIAGE_BATCH_MAX_TURNS
    fp = {"server": {"tech": ["nginx"], "cve": []}, "client": {}, "js": {}}
    provider = FakeProvider(['[]'])
    run_triage_batch([{"host": "a.t.com", "fp": fp, "cve_leads": ""}],
                     in_scope=["*.t.com"], provider=provider)
    assert provider.last_kwargs["max_turns"] == TRIAGE_BATCH_MAX_TURNS
