from amaterasu.agent.analyst import analyze
from amaterasu.agent.recon import discover
from amaterasu.agent.scope_gate import ScopeGate


class _Hit:
    def __init__(self, ref, source, tier, vc, snip):
        self.ref, self.source, self.impact_tier = ref, source, tier
        self.vuln_class, self.snippet, self.title = vc, snip, ref


def test_analyze_turns_hits_into_intel():
    def fake_query(text):
        return [_Hit("CVE-2021-43798", "watchstack", 0, ["lfi"], "Grafana path traversal"),
                _Hit("lfi-path-traversal", "arsenal", 2, ["lfi"], "hunt LFI skill")]
    intel = analyze("Grafana 8.3.0 lfi", query_fn=fake_query)
    assert len(intel) == 2
    assert intel[0]["ref"] == "CVE-2021-43798"
    assert intel[0]["source"] == "watchstack"
    assert intel[0]["impact_tier"] == 0
    assert "lfi" in intel[0]["vuln_class"]


def test_discover_scope_filters_subdomains():
    class _Res:
        def __init__(self, out): self.stdout = out
    def fake_runner(tool, target):
        assert tool == "subfinder"
        return _Res("api.t.com\nblog.t.com\nevil.com\n")
    g = ScopeGate(["*.t.com"], ["blog.t.com"])
    subs = discover("t.com", g, runner_fn=fake_runner)
    assert "api.t.com" in subs
    assert "blog.t.com" not in subs        # excluded
    assert "evil.com" not in subs          # out of scope
