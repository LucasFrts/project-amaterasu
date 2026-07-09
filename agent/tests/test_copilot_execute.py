from amaterasu.agent import copilot
from amaterasu.agent.scope_gate import ScopeGate


class _Backend:
    def __init__(self):
        self.calls = []
    def navigate(self, url):
        self.calls.append(("navigate", url))
    def click(self, uid):
        self.calls.append(("click", uid))
    def evaluate(self, script):
        self.calls.append(("evaluate", script))
        return "EVAL"


GATE = ScopeGate(["h.test"])


def test_execute_navigate_drives_backend():
    b = _Backend()
    out = copilot.execute_action({"action": "navigate", "url": "https://h.test/x"},
                                 b, apex_dir="/t", scope_gate=GATE)
    assert b.calls == [("navigate", "https://h.test/x")]
    assert out["ok"] and out["landed_url"] == "https://h.test/x"


def test_execute_click_drives_backend():
    b = _Backend()
    copilot.execute_action({"action": "click", "uid": "u9"}, b, apex_dir="/t", scope_gate=GATE)
    assert b.calls == [("click", "u9")]


def test_execute_replay_uses_named_identity_and_send_fn(monkeypatch):
    seen = {}
    def fake_replay(inst, *, identity, scope_gate, send_fn, confirm=False):
        seen.update(instance=inst, identity=identity, confirm=confirm)
        return {"status": 200, "body": "ok"}
    monkeypatch.setattr(copilot.replay_mod, "replay", fake_replay)
    monkeypatch.setattr(copilot.session_mod, "load", lambda apex_dir, name: {"name": name})
    out = copilot.execute_action(
        {"action": "replay", "instance": {"method": "GET", "url": "https://h.test/api/1"},
         "identity": "userB"}, _Backend(), apex_dir="/t", scope_gate=GATE,
        send_fn=lambda *a, **k: {})
    assert seen["identity"] == {"name": "userB"}          # loaded by name, not inlined
    assert out["ok"] and out["result"]["status"] == 200


def test_execute_done_is_noop():
    out = copilot.execute_action({"action": "done"}, _Backend(), apex_dir="/t", scope_gate=GATE)
    assert out["action"] == "done" and out["ok"]
