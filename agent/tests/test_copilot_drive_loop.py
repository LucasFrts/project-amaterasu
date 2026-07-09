from amaterasu.agent import copilot
from amaterasu.agent.scope_gate import ScopeGate


class _Backend:
    def __init__(self):
        self.calls = []
    def snapshot_dom(self):
        return "SNAP"
    def observe_network(self):
        return []
    def navigate(self, url):
        self.calls.append(url)
    def get_request(self, ref):
        return {}


class _ScriptProvider:
    """Returns a scripted sequence of action JSONs, one per complete() call."""
    def __init__(self, actions):
        self._actions = list(actions)
    def complete(self, prompt, **k):
        import json
        return json.dumps(self._actions.pop(0)) if self._actions else '{"action":"done"}'


GATE = ScopeGate(["h.test"])


def test_loop_stops_on_done():
    prov = _ScriptProvider([{"action": "navigate", "url": "https://h.test/a", "why": "x"},
                            {"action": "done", "why": "met"}])
    out = copilot.drive_loop(
        _Backend(), apex_dir="/t", in_scope_fn=GATE.allows, origin_apex="h.test",
        scope_gate=GATE, provider=prov, goal="g", control_fn=lambda: True,
        now_fn=lambda: 0.0)
    assert out["stopped"] == "done"
    assert "https://h.test/a" in out["visited"]


def test_loop_stops_immediately_on_revoke():
    prov = _ScriptProvider([{"action": "navigate", "url": "https://h.test/a"}])
    out = copilot.drive_loop(
        _Backend(), apex_dir="/t", in_scope_fn=GATE.allows, origin_apex="h.test",
        scope_gate=GATE, provider=prov, goal="g", control_fn=lambda: False,   # revoked
        now_fn=lambda: 0.0)
    assert out["stopped"] == "revoked" and out["steps"] == 0


def test_loop_refuses_out_of_scope_navigate():
    prov = _ScriptProvider([{"action": "navigate", "url": "https://evil.test/x"}])
    b = _Backend()
    out = copilot.drive_loop(
        b, apex_dir="/t", in_scope_fn=GATE.allows, origin_apex="h.test",
        scope_gate=GATE, provider=prov, goal="g", control_fn=lambda: True, now_fn=lambda: 0.0)
    assert out["stopped"] == "scope-refused"
    assert b.calls == []                        # the out-of-scope nav NEVER executed


def test_loop_bounded_by_max_steps():
    # provider always says navigate in-scope -> never 'done' -> the bound must stop it
    prov = _ScriptProvider([{"action": "navigate", "url": "https://h.test/a"}] * 100)
    out = copilot.drive_loop(
        _Backend(), apex_dir="/t", in_scope_fn=GATE.allows, origin_apex="h.test",
        scope_gate=GATE, provider=prov, goal="g", control_fn=lambda: True,
        now_fn=lambda: 0.0, max_steps=3)
    assert out["stopped"] == "bounded" and out["steps"] == 3
