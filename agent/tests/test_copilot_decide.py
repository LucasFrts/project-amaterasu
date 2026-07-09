from amaterasu.agent import copilot
from amaterasu.agent.scope_gate import ScopeGate


class _Prov:
    def __init__(self, text):
        self.text = text
    def complete(self, prompt, **k):
        return self.text


def test_decide_parses_structured_action():
    p = _Prov('{"action":"navigate","url":"https://h.test/panel","why":"open panel"}')
    a = copilot.decide_action("SNAP", [], "find idor", provider=p)
    assert a["action"] == "navigate" and a["url"] == "https://h.test/panel"


def test_decide_unparseable_is_done():
    a = copilot.decide_action("SNAP", [], "goal", provider=_Prov("i cannot"))
    assert a["action"] == "done"


def test_gate_refuses_out_of_scope_navigate():
    gate = ScopeGate(["h.test"])
    ok, reason = copilot.gate_action({"action": "navigate", "url": "https://evil.test/x"},
                                     scope_gate=gate)
    assert ok is False and "scope" in reason.lower()


def test_gate_allows_in_scope_navigate_and_click():
    gate = ScopeGate(["h.test"])
    assert copilot.gate_action({"action": "navigate", "url": "https://h.test/a"},
                               scope_gate=gate)[0] is True
    assert copilot.gate_action({"action": "click", "uid": "u1"}, scope_gate=gate)[0] is True


def test_gate_refuses_out_of_scope_replay():
    gate = ScopeGate(["h.test"])
    ok, _ = copilot.gate_action(
        {"action": "replay", "instance": {"url": "https://evil.test/api"}}, scope_gate=gate)
    assert ok is False


def test_evaluate_removed_from_actions():
    """FIX 2: evaluate is uncontained (arbitrary JS can fetch to any origin,
    bypassing the scope gate) — it must not be an autonomous action for Slice 2."""
    assert "evaluate" not in copilot._ACTIONS


def test_gate_refuses_evaluate_defense_in_depth():
    gate = ScopeGate(["h.test"])
    ok, reason = copilot.gate_action({"action": "evaluate", "script": "x"}, scope_gate=gate)
    assert ok is False and reason == "evaluate-disabled"
