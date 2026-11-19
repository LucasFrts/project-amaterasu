"""Item-1 verification: does the ACTUAL orchestrator promote path dedup two
same-(class, endpoint) candidates?

A measured run showed 28 `finding` events with `finding_deduped: 0`, where prior
runs deduped sibling-class promotions. The dedup gate (`finding_gate`) is unit
tested at 47 green, but those tests seed `confirmed` directly; this file drives
two candidates SEQUENTIALLY through `_validate_candidate` against a REAL
blackboard `Subdomain` (so the real `sd.confirm` dedup participates) and asserts
the second is deduped. If this passes, dedup works end-to-end and a `0`-deduped
run was legitimate run-variance (28 distinct (family, endpoint) findings), not a
regression.
"""
from __future__ import annotations

from amaterasu.agent import orchestrator
from amaterasu.agent.blackboard import Apex


class _Gate:
    def allows(self, url):
        return True


class _Elog:
    def __init__(self):
        self.events = []

    def emit(self, kind, **kw):
        self.events.append((kind, kw))
        return f"id-{len(self.events)}"

    def subsystem(self, name, **counters):
        self.emit("subsystem", detail={"name": name, **counters})


def _run_validate(cand, sd, elog, calls, monkeypatch):
    """Drive one candidate through the real _validate_candidate, stubbing only the
    LLM validate call + the network-touching evidence seams. sd is a REAL
    Subdomain, so its real confirm()/is_duplicate_finding runs."""
    def run_agent(role, body, in_scope, *, provider, model, thinking, max_turns=None):
        calls.append(role)
        return {"data": {"confirmed": True, "severity": "critical", "poc": cand["poc"]}}
    monkeypatch.setattr(orchestrator, "run_agent", run_agent)
    monkeypatch.setattr(orchestrator, "scope_audit", lambda *a, **k: False)
    monkeypatch.setattr(orchestrator.impact_validation, "impact_check",
                        lambda c, **kw: None)
    return orchestrator._validate_candidate(
        cand, sub={"host": "h.t"}, parent="rid", in_scope=lambda u: True,
        gate=_Gate(), provider=object(), pick=lambda p: "m",
        think=lambda p: False, elog=elog, sd=sd, strategist=None,
        identities=[], replay_send_fn=None)


def _sd(tmp_path):
    apex = Apex(tmp_path / "apex")
    apex.add_subdomain("h.t", live=True, tech=[])
    return apex.subdomain("h.t")


def test_two_same_class_endpoint_candidates_dedup_via_real_promote_path(tmp_path, monkeypatch):
    """CANONICAL VERIFICATION. Candidate 1 (sqli @ /rest/user/login) promotes;
    candidate 2 — same class, same endpoint, different free-text label — is
    deduped by the early gate BEFORE a second validate LLM is spent."""
    sd, elog, calls = _sd(tmp_path), _Elog(), []

    first = {"vuln_class": "sqli", "poc": "POST /rest/user/login HTTP/1.1"}
    assert _run_validate(first, sd, elog, calls, monkeypatch) is True
    assert calls == ["validate"]                       # first paid for one validate
    assert len(sd.state["confirmed"]) == 1             # really appended to state

    second = {"vuln_class": "sql injection (authentication bypass)",
              "poc": "POST /rest/user/login HTTP/1.1"}
    assert _run_validate(second, sd, elog, calls, monkeypatch) is False
    assert calls == ["validate"]                       # NO second validate spent
    assert len(sd.state["confirmed"]) == 1             # nothing added

    deduped = [k for k, _ in elog.events if k == "finding_deduped"]
    assert deduped, "expected a finding_deduped event on the duplicate"
    ev = next(kw for k, kw in elog.events if k == "finding_deduped")
    assert ev["detail"]["reason"] == "duplicate_of_confirmed"


def test_sibling_class_same_endpoint_also_dedups(tmp_path, monkeypatch):
    """Injection-FAMILY siblings (sqli then ssti) on the same endpoint collapse —
    the family map, not just the exact class, drives the dedup."""
    sd, elog, calls = _sd(tmp_path), _Elog(), []
    first = {"vuln_class": "sqli", "poc": "GET /api/x?id=1 HTTP/1.1"}
    assert _run_validate(first, sd, elog, calls, monkeypatch) is True

    sib = {"vuln_class": "ssti", "poc": "GET /api/x?id=1 HTTP/1.1"}
    assert _run_validate(sib, sd, elog, calls, monkeypatch) is False
    assert calls == ["validate"]                       # sibling deduped, no 2nd LLM


def test_distinct_endpoints_do_not_dedup(tmp_path, monkeypatch):
    """CONTROL. 28 distinct (family, endpoint) findings must ALL promote with zero
    dedups — this is exactly the legitimate `finding_deduped: 0` shape. Proves the
    gate does not over-merge; a 0-deduped run is not inherently a regression."""
    sd, elog, calls = _sd(tmp_path), _Elog(), []
    n = 28
    for i in range(n):
        cand = {"vuln_class": "sqli", "poc": f"GET /api/e{i}?id=1 HTTP/1.1"}
        assert _run_validate(cand, sd, elog, calls, monkeypatch) is True
    assert len(sd.state["confirmed"]) == n
    assert calls == ["validate"] * n                   # every one validated
    assert [k for k, _ in elog.events if k == "finding_deduped"] == []
