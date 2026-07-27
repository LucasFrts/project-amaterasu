from amaterasu.agent.recon_strategist import ReconTheory, recon_strategist_body


def test_recon_theory_from_reply_parses_stages():
    data = {"stages": [{"tool": "naabu", "host": "a.x", "reason": "no WAF/CDN detected"}]}
    theory = ReconTheory.from_reply(data)
    assert theory is not None
    assert theory.stages == [{"tool": "naabu", "host": "a.x", "reason": "no WAF/CDN detected"}]


def test_recon_theory_from_reply_rejects_non_dict():
    assert ReconTheory.from_reply(None) is None
    assert ReconTheory.from_reply("not a dict") is None
    assert ReconTheory.from_reply([1, 2, 3]) is None


def test_recon_theory_from_reply_rejects_dict_without_stages_key():
    assert ReconTheory.from_reply({"unrelated": "data"}) is None


def test_recon_theory_from_reply_defaults_missing_stages_to_empty_list():
    theory = ReconTheory.from_reply({"stages": None})
    assert theory is not None
    assert theory.stages == []


def test_recon_strategist_body_mentions_host_and_digest():
    body = recon_strategist_body("a.x", "SURFACE_SO_FAR=3 hosts, 12 endpoints", [])
    assert "a.x" in body
    assert "SURFACE_SO_FAR=3 hosts, 12 endpoints" in body
    assert "```json```".strip("`") in body or "json" in body.lower()


def test_recon_strategist_body_renders_recall_hits():
    hits = [{"tier": "target", "claim": "shuffledns found nothing new on prior run"}]
    body = recon_strategist_body("a.x", "digest", hits)
    assert "shuffledns found nothing new on prior run" in body


def test_recon_strategist_body_handles_empty_recall():
    body = recon_strategist_body("a.x", "digest", [])
    assert "(memory empty this run)" in body or "no prior" in body.lower()


from amaterasu.agent.strategist import StrategistLedger
from amaterasu.agent.recon_strategist import ReconStrategist


class _FakeProvider:
    pass


def _fake_run_agent_factory(reply_data):
    calls = []

    def _run_agent(role, body, in_scope, *, provider, model, thinking=None, tools_on=False):
        calls.append({"role": role, "body": body, "model": model, "tools_on": tools_on})
        return {"role": role, "raw": "...", "data": reply_data}
    _run_agent.calls = calls
    return _run_agent


def test_suggest_returns_theory_and_calls_recon_strategist_role():
    fake_run_agent = _fake_run_agent_factory({"stages": [{"tool": "naabu", "host": "a.x", "reason": "no WAF"}]})
    ledger = StrategistLedger(live_hosts=1)
    rs = ReconStrategist(provider=_FakeProvider(), in_scope=["a.x"], ledger=ledger,
                         run_agent_fn=fake_run_agent, recall_fn=lambda *a, **kw: [])
    theory = rs.suggest("a.x", {"surface": []}, trigger="post-triage", lead_key="a.x:recon")
    assert theory is not None
    assert theory.stages == [{"tool": "naabu", "host": "a.x", "reason": "no WAF"}]
    assert fake_run_agent.calls[0]["role"] == "recon_strategist"
    assert fake_run_agent.calls[0]["tools_on"] is False


def test_suggest_respects_ledger_budget():
    # floor_seconds=0 so the 60s floor-between-calls gate can never be the
    # blocker here — this isolates budget exhaustion specifically.
    # strategist_budget(live_hosts=1) = max(2, ceil(1/3)) = 2, so the ledger
    # allows exactly 2 reflections before StrategistLedger.remaining <= 0.
    fake_run_agent = _fake_run_agent_factory({"stages": []})
    ledger = StrategistLedger(live_hosts=1, floor_seconds=0)
    rs = ReconStrategist(provider=_FakeProvider(), in_scope=["a.x"], ledger=ledger,
                         run_agent_fn=fake_run_agent, recall_fn=lambda *a, **kw: [])
    first = rs.suggest("a.x", {"candidates": []}, trigger="post-triage", lead_key="a.x:recon-1")
    second = rs.suggest("a.x", {"candidates": [1]}, trigger="post-triage", lead_key="a.x:recon-2")
    third = rs.suggest("a.x", {"candidates": [1, 2]}, trigger="post-triage", lead_key="a.x:recon-3")
    assert first is not None
    assert second is not None
    assert third is None   # budget exhausted (ledger.remaining <= 0), not the floor
    assert ledger.remaining <= 0
    assert len(fake_run_agent.calls) == 2


def test_suggest_returns_none_on_malformed_reply():
    fake_run_agent = _fake_run_agent_factory({"not_stages": "garbage"})
    ledger = StrategistLedger(live_hosts=5)
    rs = ReconStrategist(provider=_FakeProvider(), in_scope=["a.x"], ledger=ledger,
                         run_agent_fn=fake_run_agent, recall_fn=lambda *a, **kw: [])
    assert rs.suggest("a.x", {"surface": []}, trigger="post-triage", lead_key="a.x:recon") is None


def test_suggest_never_raises_on_run_agent_exception():
    def _boom(*a, **kw):
        raise RuntimeError("provider exploded")
    ledger = StrategistLedger(live_hosts=5)
    rs = ReconStrategist(provider=_FakeProvider(), in_scope=["a.x"], ledger=ledger,
                         run_agent_fn=_boom, recall_fn=lambda *a, **kw: [])
    assert rs.suggest("a.x", {"surface": []}, trigger="post-triage", lead_key="a.x:recon") is None


def test_recon_strategist_role_gets_recon_playbook_skill_injected():
    from amaterasu.agent import personas
    context = personas.build_context("recon_strategist", None)
    assert "# SKILL: recon-playbook" in context
    assert "recon-playbook" not in personas._REFERENCE_ONLY
