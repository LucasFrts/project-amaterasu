from amaterasu.agent import orchestrator
from amaterasu.agent.orchestrator import run
from amaterasu.agent.provider import FakeProvider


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


# --- T5: the escalation's real battery_evidence must reach the hunt-path
# _validate_candidate call sites. I4 correctly removed the `cand`-sourced
# fallback (test_validate_candidate_ignores_self_authored_battery_evidence
# above), but nothing replaced it on the hunt path -- a chained candidate
# produced from an escalated lead reached the gate with no deterministic
# proof of the underlying fact. This end-to-end run() test is the only way
# to prove the real orchestrator wiring (not just _validate_candidate in
# isolation): it seeds a battery brief with a confirmed class + staged
# evidence, lets the real hunt loop escalate a same-class lead, and checks
# the SECOND validate call (the hunt-produced candidate's, not the battery
# bridge's own staged-candidate validate) carries the block.


class _Res:
    def __init__(self, out):
        self.stdout = out


def _fake_run_battery(sd, *, base_url, in_scope, send_fn, budget=None, **_kwargs):
    # **_kwargs absorbs `pacer`/`corpus_items` (request-corpus-pipeline's own
    # additions to the real `_run_battery` signature, post-dating this
    # fixture) so this fake stays a drop-in replacement regardless of which
    # optional kwargs the real call site threads through.
    brief = {
        "confirmed_classes": ["lfi"],
        "signals": [],
        "cleared_classes": [],
        "staged_candidates": [{
            "vuln_class": "lfi", "url": "https://api.t.com/battery-hit",
            "battery_evidence": {"tier": "strong", "otype": "signature",
                                 "evidence": {"match": "root:x:0:0:root"},
                                 "url": "https://api.t.com/battery-hit"},
        }],
        "results": [],
    }
    sd.set_battery(brief)
    return brief


_HUNT_CANDIDATE = {
    "vuln_class": "lfi", "url": "https://api.t.com/other", "poc": "p",
    "request": "GET https://api.t.com/other HTTP/1.1\nHost: api.t.com",
    "response": "HTTP/1.1 200 OK\nroot:x:0:0:root:/root:/bin/bash",
}


class _RoleAwareProvider:
    """Real run_agent + real laps consume a variable, hard-to-predict number
    of provider.complete() calls per lead (laps, wave width, strategist
    reflect triggers) -- a FakeProvider's fixed-position reply queue cannot
    be aligned to a specific call index reliably. This provider instead
    answers EVERY call based on which role's persona preamble is in the
    prompt, so the outcome is deterministic regardless of how many laps/
    calls the real hunt loop spends getting there. Mirrors FakeProvider's
    `.calls`/`.event_log` contract so it works as a drop-in `provider=`."""

    def __init__(self):
        self.calls: list[str] = []
        self.event_log = None

    def complete(self, prompt: str, *, model="", max_turns=0, timeout=0,
                 tools_on=False, thinking=None) -> str:
        self.calls.append(prompt)
        if "AGENT PERSONA (hunt)" in prompt:
            import json as _json
            return "hunt ```json\n" + _json.dumps(_HUNT_CANDIDATE) + "\n```"
        if "AGENT PERSONA (validate)" in prompt:
            return ('validate ```json\n{"confirmed": true, "severity": "high", '
                    '"poc": "chained"}\n```')
        return "```json\n{}\n```"


def test_escalated_hunt_candidate_carries_battery_evidence_into_validate(tmp_path, monkeypatch):
    """T5: seed a battery brief with a confirmed class + staged evidence, let
    the real hunt loop escalate a same-class (different-endpoint) lead, and
    check that AT LEAST ONE validate call for the hunt-PRODUCED candidate (url
    .../other, never the battery bridge's own .../battery-hit staged-candidate
    validate, which always carries the block regardless of T5) carries the
    "DETERMINISTIC BATTERY ORACLE" block."""
    from amaterasu.agent.memory.writer import NullMemoryWriter
    monkeypatch.setattr("amaterasu.agent.cve_match.match_cves", lambda *a, **k: [])
    monkeypatch.setattr("amaterasu.agent.cve_match.fp_products", lambda *a, **k: [])
    from amaterasu.agent import replay as replay_mod
    monkeypatch.setattr(
        replay_mod, "build_send_fn",
        lambda *a, **k: (lambda m, u, h, b: {"status": 200, "headers": {}, "body": ""}))
    monkeypatch.setattr(orchestrator, "_run_battery", _fake_run_battery)

    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")

    provider = _RoleAwareProvider()
    seed = [{"url": "https://api.t.com/other", "param": "f", "vuln_class": "lfi", "impact_tier": 0}]
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
        seed_surface=seed, phases=["recon", "battery", "hunt", "validate"],
        mock=True, memory_writer=NullMemoryWriter())

    validate_calls = [c for c in provider.calls if "AGENT PERSONA (validate)" in c]
    hunt_calls = [c for c in provider.calls if "AGENT PERSONA (hunt)" in c]
    battery_bridge_calls = [c for c in validate_calls if "battery-hit" in c]
    hunt_path_calls = [c for c in validate_calls if "api.t.com/other" in c]
    # sanity: the escalation actually fired (the precondition for T5 to matter).
    assert any("BATTERY ESCALATION" in c for c in hunt_calls)
    # sanity: the battery bridge's OWN staged-candidate validate always carries
    # the block (pre-existing, unaffected by T5) -- proves the test's own
    # plumbing (battery seed, FakeProvider stand-in) is sound.
    assert battery_bridge_calls and all(
        "DETERMINISTIC BATTERY ORACLE" in c for c in battery_bridge_calls)
    # the actual T5 assertion: at least one hunt-PRODUCED candidate's validate
    # call carries the block too.
    assert hunt_path_calls, "escalated lead never reached a hunt-path validate call"
    assert any("DETERMINISTIC BATTERY ORACLE" in c for c in hunt_path_calls)


def test_candidate_self_authored_battery_evidence_never_reaches_hunt_path_validate(
        tmp_path, monkeypatch):
    """The other half of T5's acceptance: a candidate that self-authors a
    battery_evidence key (LLM-authored, not code-verified) must still never
    render under "DETERMINISTIC BATTERY ORACLE" -- T5 threads the
    orchestrator-held item's battery_evidence, never cand's own."""
    monkeypatch.setattr("amaterasu.agent.cve_match.match_cves", lambda *a, **k: [])
    monkeypatch.setattr("amaterasu.agent.cve_match.fp_products", lambda *a, **k: [])
    from amaterasu.agent import replay as replay_mod
    monkeypatch.setattr(
        replay_mod, "build_send_fn",
        lambda *a, **k: (lambda m, u, h, b: {"status": 200, "headers": {}, "body": ""}))

    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")

    provider = FakeProvider([
        ('hunt ```json\n{"vuln_class":"lfi","url":"https://api.t.com/other","poc":"p",'
         '"battery_evidence":{"tier":"strong","otype":"sql-error",'
         '"evidence":{"fabricated":true},"url":"https://api.t.com/other"}}\n```'),
        'validate ```json\n{"confirmed": true, "severity": "high", "poc": "p"}\n```',
    ])
    seed = [{"url": "https://api.t.com/other", "param": "f", "vuln_class": "lfi", "impact_tier": 0}]
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
        seed_surface=seed, phases=["recon", "hunt", "validate"])

    assert len(provider.calls) >= 2
    hunt_path_validate_body = provider.calls[1]
    assert "DETERMINISTIC BATTERY ORACLE" not in hunt_path_validate_body
    assert "fabricated" not in hunt_path_validate_body
