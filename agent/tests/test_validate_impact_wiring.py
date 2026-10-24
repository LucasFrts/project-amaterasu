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
    def run_agent(role, body, in_scope, *, provider, model, thinking, max_turns=None):
        captured["body"] = body
        captured["max_turns"] = max_turns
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


def test_validate_candidate_ignores_self_authored_battery_evidence(monkeypatch):
    """I4: cand is the hunt agent's own candidate dict. A `battery_evidence` key
    on it is LLM-authored, not code-verified — it must never fall through to
    _validate_body and render under "DETERMINISTIC BATTERY ORACLE (code-verified,
    not a guess)". Only an explicit battery_evidence= kwarg (from the real
    battery brief) may render that block."""
    captured = {}
    monkeypatch.setattr(orchestrator, "run_agent", _run_agent_stub(captured))
    monkeypatch.setattr(orchestrator, "scope_audit", lambda *a, **k: False)
    monkeypatch.setattr(orchestrator.impact_validation, "impact_check",
                        lambda cand, **kw: None)
    sd, elog = _SD(), _Elog()
    promoted = orchestrator._validate_candidate(
        {"vuln_class": "xss", "url": "https://h.t/x", "poc": "p",
         "battery_evidence": {"tier": "strong", "otype": "sql-error",
                              "evidence": {"fabricated": True}, "url": "https://h.t/x"}},
        sub={"host": "h.t"}, parent="rid", in_scope=lambda u: True, gate=_Gate(),
        provider=object(), pick=lambda p: "m", think=lambda p: False,
        elog=elog, sd=sd, strategist=None, identities=[], replay_send_fn=None)
    assert promoted is True
    assert "DETERMINISTIC BATTERY ORACLE" not in captured["body"]


def test_validate_candidate_caps_turns_below_full_budget(monkeypatch):
    # Validate is a bounded 7-Q gate re-check, not open-ended exploration. It must
    # run on a TIGHT turn budget, not the full 40-turn hunt budget — otherwise one
    # weak candidate's agentic flail re-sends its growing transcript for dozens of
    # turns (observed: a 41-turn validate = 939K input tokens, $0.27 on one reject).
    from amaterasu.agent.config import VALIDATE_MAX_TURNS, HUNT_MAX_TURNS
    assert VALIDATE_MAX_TURNS < HUNT_MAX_TURNS
    captured = {}
    monkeypatch.setattr(orchestrator, "run_agent", _run_agent_stub(captured))
    monkeypatch.setattr(orchestrator, "scope_audit", lambda *a, **k: False)
    monkeypatch.setattr(orchestrator.impact_validation, "impact_check", lambda cand, **kw: None)
    sd, elog = _SD(), _Elog()
    orchestrator._validate_candidate(
        {"vuln_class": "xss", "url": "https://h.t/x", "poc": "p"},
        sub={"host": "h.t"}, parent="rid", in_scope=lambda u: True, gate=_Gate(),
        provider=object(), pick=lambda p: "m", think=lambda p: False,
        elog=elog, sd=sd, strategist=None, identities=[], replay_send_fn=None)
    assert captured["max_turns"] == VALIDATE_MAX_TURNS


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
