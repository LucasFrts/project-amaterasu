"""Task 5 — config-gated (sub_type=gated_off) source leads surface as unconfirmed
source-grounded hypotheses, never as confirmed findings."""
from __future__ import annotations

from amaterasu.agent.orchestrator import (_source_hypotheses,
                                          _render_hypotheses_block)


class _FakeSub:
    def __init__(self, state):
        self.state = state


class _FakeApex:
    def __init__(self, subs: dict):
        self._subs = {h: _FakeSub(s) for h, s in subs.items()}
        self.state = {"subdomains": [{"host": h} for h in subs], "confirmed": []}

    def subdomain(self, host):
        return self._subs[host]


def _gated_item():
    return {"url": "https://x.com/exp", "host": "x.com", "param": "",
            "vuln_class": "ssrf", "source_grounded": True, "sub_type": "gated_off",
            "gated_by": "config.experimental",
            "evidence": {"file": "r.js", "line": 2, "snippet": "axios.get(url)"}}


def _reachable_item():
    return {"url": "https://x.com/u", "host": "x.com", "param": "id",
            "vuln_class": "idor", "source_grounded": True, "sub_type": "reachable",
            "gated_by": None,
            "evidence": {"file": "u.js", "line": 7, "snippet": "db.get(id)"}}


def test_gated_off_lead_becomes_hypothesis():
    apex = _FakeApex({"x.com": {"surface": [_gated_item()], "hypotheses": []}})
    hyps = _source_hypotheses(apex)
    assert len(hyps) == 1
    h = hyps[0]
    assert h["vuln_class"] == "ssrf"
    assert h["confirmed"] is False
    assert h["gated_by"] == "config.experimental"
    assert h["evidence"]["file"] == "r.js"
    assert apex.state["confirmed"] == []   # never promoted


def test_reachable_lead_not_auto_hypothesis():
    apex = _FakeApex({"x.com": {"surface": [_reachable_item()], "hypotheses": []}})
    assert _source_hypotheses(apex) == []


def test_report_lists_hypotheses():
    block = _render_hypotheses_block([{
        "vuln_class": "ssrf", "host": "x.com", "url": "https://x.com/exp",
        "gated_by": "config.experimental", "confirmed": False,
        "evidence": {"file": "r.js", "line": 2, "snippet": "axios.get(url)"}}])
    assert "Source-grounded hypotheses" in block
    assert "r.js:2" in block
    assert "config.experimental" in block
    assert _render_hypotheses_block([]) == ""
