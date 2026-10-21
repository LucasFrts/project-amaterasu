"""Until the egress iptables seal lands, the strix_exploit auto-phase runs ONLY
against a loopback/eval target (no external host to leak the real IP to) and on
the DIRECT egress (the proxy path to localhost:PORT hits the known loopback-proxy
hang). A real target is skipped."""
import pytest

from amaterasu.agent import orchestrator


def test_strix_gate_loopback_runs_direct():
    assert orchestrator._strix_egress_or_skip("http://localhost:3000") == "direct"
    assert orchestrator._strix_egress_or_skip("http://127.0.0.1:8080") == "direct"


def test_strix_gate_real_target_skips():
    assert orchestrator._strix_egress_or_skip("https://real.example.com") is None
    assert orchestrator._strix_egress_or_skip("http://10.0.0.5") is None


class _FakeSub:
    def __init__(self, state):
        self.state = state


class _FakeApex:
    """Duck-typed stand-in for blackboard.Apex: `state["subdomains"]` + `subdomain()`."""

    def __init__(self, subs):
        self.state = {"subdomains": [{"host": h} for h in subs]}
        self._subs = {h: _FakeSub(st) for h, st in subs.items()}

    def subdomain(self, host):
        return self._subs[host]


def test_open_priority_target_native_canonical_class_counts():
    apex = _FakeApex({"h": {"candidates": [{"vuln_class": "sqli"}]}})
    assert orchestrator._strix_has_open_priority_target(apex) is True


def test_open_priority_target_strix_raw_cwe_is_not_false_skipped():
    # strix-ingested hypothesis stores the raw CWE id; unrecognized CWE ids fail open.
    apex = _FakeApex({"h": {"hypotheses": [{"vuln_class": "CWE-89"}]}})
    assert orchestrator._strix_has_open_priority_target(apex) is True


def test_open_priority_target_strix_free_text_title_is_coerced():
    apex = _FakeApex({"h": {"hypotheses": [{"vuln_class": "SQL Injection in /rest/login"}]}})
    assert orchestrator._strix_has_open_priority_target(apex) is True


def test_open_priority_target_out_of_class_only_skips():
    apex = _FakeApex({"h": {"candidates": [{"vuln_class": "cors-misconfig"}],
                             "hypotheses": [{"vuln_class": "Verbose error page disclosure"}]}})
    assert orchestrator._strix_has_open_priority_target(apex) is False


def test_open_priority_target_nothing_triaged_skips():
    assert orchestrator._strix_has_open_priority_target(_FakeApex({"h": {}})) is False


def test_open_priority_target_confirmed_alone_does_not_count():
    # confirmed findings already carry a full PoC; only unresolved items qualify.
    apex = _FakeApex({"h": {"confirmed": [{"vuln_class": "sqli"}]}})
    apex.state["confirmed"] = [{"vuln_class": "sqli"}]
    assert orchestrator._strix_has_open_priority_target(apex) is False
