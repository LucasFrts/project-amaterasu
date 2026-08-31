from amaterasu.agent import orchestrator


class _Gate:
    def allows(self, url):
        return True


class _SD:
    def __init__(self):
        self.confirmed = []

    def confirm(self, f):
        self.confirmed.append(f)


class _Elog:
    def __init__(self):
        self.events = []

    def emit(self, kind, **kw):
        self.events.append((kind, kw))
        return f"id-{len(self.events)}"

    def subsystem(self, name, **counters):
        # Mirrors telemetry.EventLog.subsystem: every candidate now records whether
        # the impact check ran, so a skip is attributable in the health report.
        self.emit("subsystem", detail={"name": name, **counters})


def _run_agent_stub(captured):
    def run_agent(role, body, in_scope, *, provider, model, thinking):
        captured["body"] = body
        return {"data": {"confirmed": True, "severity": "high", "poc": "GET /acct/2"}}
    return run_agent


def test_validate_candidate_injects_impact_and_promotes(monkeypatch):
    captured = {}
    monkeypatch.setattr(orchestrator, "run_agent", _run_agent_stub(captured))
    monkeypatch.setattr(orchestrator, "scope_audit", lambda *a, **k: False)  # nothing out of scope
    # deterministic impact verdict
    monkeypatch.setattr(orchestrator.impact_validation, "impact_check",
                        lambda cand, **kw: {"ran": True,
                                            "verdicts": [{"vuln_class": "idor",
                                                          "confidence": "high", "why": "leak"}],
                                            "top": {"vuln_class": "idor",
                                                    "confidence": "high", "why": "leak"},
                                            "identities_used": {"owner": "a", "other": "b"},
                                            "bet_claim": "x", "refused": None})
    sd, elog = _SD(), _Elog()
    promoted = orchestrator._validate_candidate(
        {"vuln_class": "idor", "url": "https://h.t/acct/1", "poc": "GET /acct/2"},
        sub={"host": "h.t"}, parent="rid", in_scope=lambda u: True, gate=_Gate(),
        provider=object(), pick=lambda p: "m", think=lambda p: False,
        elog=elog, sd=sd, strategist=None, identities=[{"name": "a"}, {"name": "b"}],
        replay_send_fn=lambda *a, **k: {"status": 200, "body": ""})
    assert promoted is True
    assert "DETERMINISTIC REPLAY" in captured["body"]           # impact reached the gate
    assert sd.confirmed and sd.confirmed[0]["vuln_class"] == "idor"
    assert any(k == "impact_check" for k, _ in elog.events)     # telemetry emitted


def test_validate_candidate_pure_llm_fallback_when_impact_none(monkeypatch):
    captured = {}
    monkeypatch.setattr(orchestrator, "run_agent", _run_agent_stub(captured))
    monkeypatch.setattr(orchestrator, "scope_audit", lambda *a, **k: False)
    monkeypatch.setattr(orchestrator.impact_validation, "impact_check",
                        lambda cand, **kw: None)
    sd, elog = _SD(), _Elog()
    promoted = orchestrator._validate_candidate(
        {"vuln_class": "xss", "url": "https://h.t/x", "poc": "p"},
        sub={"host": "h.t"}, parent="rid", in_scope=lambda u: True, gate=_Gate(),
        provider=object(), pick=lambda p: "m", think=lambda p: False,
        elog=elog, sd=sd, strategist=None, identities=[], replay_send_fn=None)
    assert promoted is True
    assert "DETERMINISTIC REPLAY" not in captured["body"]       # byte-unchanged prompt
    assert not any(k == "impact_check" for k, _ in elog.events)  # no replay event


def test_validate_candidate_scope_audit_blocks_promote(monkeypatch):
    monkeypatch.setattr(orchestrator, "run_agent", _run_agent_stub({}))
    monkeypatch.setattr(orchestrator, "scope_audit", lambda *a, **k: True)  # out of scope
    monkeypatch.setattr(orchestrator.impact_validation, "impact_check", lambda cand, **kw: None)
    sd, elog = _SD(), _Elog()
    promoted = orchestrator._validate_candidate(
        {"vuln_class": "idor", "url": "https://h.t/x", "poc": "p"},
        sub={"host": "h.t"}, parent="rid", in_scope=lambda u: True, gate=_Gate(),
        provider=object(), pick=lambda p: "m", think=lambda p: False,
        elog=elog, sd=sd, strategist=None, identities=[], replay_send_fn=None)
    assert promoted is False
    assert sd.confirmed == []
