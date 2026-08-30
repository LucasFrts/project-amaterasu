import json

from amaterasu.agent import orchestrator as orch
from amaterasu.agent import payload_forge as pf
from amaterasu.agent.blackboard import Subdomain

SCEN = [{"id": "s1", "payload": "${7*7}", "encoding": [], "rank": 1,
         "inject_at": {"location": "param", "name": "q"}, "request": "",
         "oracle": {"type": "reflect", "marker": "49", "expect": "49 in body"},
         "why": "spel", "vuln_class": "ssti"}]
ITEM = {"url": "https://t.example/s", "param": "q", "vuln_class": "ssti"}


def test_hunt_body_includes_scenarios_block_when_given():
    body = orch._hunt_body(ITEM, scenarios=SCEN)
    assert "TEST SCENARIOS" in body and "${7*7}" in body


def test_hunt_body_without_scenarios_is_unchanged():
    assert "TEST SCENARIOS" not in orch._hunt_body(ITEM)
    assert "TEST SCENARIOS" not in orch._hunt_body(ITEM, scenarios=[])


def test_hunt_body_has_one_coherent_request_budget():
    """F6: the scenarios block owns the budget when it is present; the fixed
    '2-4 DECISIVE requests' clause must not contradict it."""
    with_scen = orch._hunt_body(ITEM, scenarios=SCEN)
    without = orch._hunt_body(ITEM)
    assert "2-4 DECISIVE requests" in without
    assert "2-4 DECISIVE requests" not in with_scen
    assert "in order" in with_scen.lower()


def test_hunt_one_lead_passes_scenarios_into_the_body(monkeypatch):
    seen = {}

    def fake_run_hunt(body_fn, in_scope, **kw):
        seen["body"] = body_fn(None)
        return {"role": "hunt", "raw": "", "data": []}

    monkeypatch.setattr(orch, "run_hunt", fake_run_hunt)
    orch._hunt_one_lead(ITEM, on_lap=None, resumed=None, host_mem=[], session=None,
                        briefing="", in_scope=["t.example"], provider=object(),
                        model="m", max_turns=5, thinking=None, compaction=False,
                        scenarios=SCEN)
    assert "TEST SCENARIOS" in seen["body"]


class _SD:
    def __init__(self, fp=None):
        self.state = {"fingerprint": fp or {"server": "nginx"}}
        self.saved = None

    def set_scenarios(self, key, scenarios):
        self.saved = (key, scenarios)


def test_forge_scenarios_returns_empty_when_ledger_is_none():
    assert orch._forge_scenarios(ITEM, _SD(), ledger=None, in_scope=[],
                                 provider=None, model="m", elog=None,
                                 host="t.example") == []


def test_forge_scenarios_persists_to_the_blackboard(monkeypatch):
    monkeypatch.setattr(pf, "forge", lambda *a, **kw: SCEN)
    sd = _SD()
    out = orch._forge_scenarios(ITEM, sd, ledger=object(), in_scope=["t.example"],
                                provider=None, model="m", elog=None, host="t.example")
    assert out == SCEN
    assert sd.saved[1] == SCEN


def test_forge_scenarios_swallows_exceptions(monkeypatch):
    def boom(*a, **kw):
        raise RuntimeError("forge exploded")

    monkeypatch.setattr(pf, "forge", boom)
    assert orch._forge_scenarios(ITEM, _SD(), ledger=object(), in_scope=[],
                                 provider=None, model="m", elog=None,
                                 host="t.example") == []


def test_set_scenarios_persists_under_payload_scenarios(tmp_path):
    sd = Subdomain(tmp_path, "t.example")
    sd.set_scenarios("t.example|ssti|abc12345", SCEN)
    reloaded = json.loads((tmp_path / "t.example" / "state.json").read_text())
    assert reloaded["payload_scenarios"]["t.example|ssti|abc12345"] == SCEN
