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


def test_execute_single_replay_delete_without_confirm_passes_confirm_false(monkeypatch):
    """FIX 1: a single (non-burst/cross) replay of a destructive method must NOT
    auto-confirm. The engine only fires it when the LLM explicitly set confirm=true."""
    seen = {}
    def fake_replay(inst, *, identity, scope_gate, send_fn, confirm=False):
        seen["confirm"] = confirm
        return {"refused": True}
    monkeypatch.setattr(copilot.replay_mod, "replay", fake_replay)
    copilot.execute_action(
        {"action": "replay", "instance": {"method": "DELETE", "url": "https://h.test/api/1"}},
        _Backend(), apex_dir="/t", scope_gate=GATE, send_fn=lambda *a, **k: {})
    assert seen["confirm"] is False


def test_execute_single_replay_get_without_confirm_still_calls_replay(monkeypatch):
    seen = {}
    def fake_replay(inst, *, identity, scope_gate, send_fn, confirm=False):
        seen["called"] = True
        seen["confirm"] = confirm
        return {"status": 200}
    monkeypatch.setattr(copilot.replay_mod, "replay", fake_replay)
    out = copilot.execute_action(
        {"action": "replay", "instance": {"method": "GET", "url": "https://h.test/api/1"}},
        _Backend(), apex_dir="/t", scope_gate=GATE, send_fn=lambda *a, **k: {})
    assert seen["called"] is True
    assert out["ok"] is True


def test_execute_burst_without_confirm_passes_confirm_false(monkeypatch):
    """FIX A: the autonomous loop must not silently escalate an unconfirmed burst
    action to confirm=True — the engine only receives confirm=True when the LLM
    explicitly set action['confirm']."""
    seen = {}
    def fake_burst(inst, *, identity, scope_gate, send_fn, confirm=False):
        seen["confirm"] = confirm
        return {"vuln_class": "race", "mode": "burst", "n": 3, "successes": 0,
                "signal": False, "confidence": "none", "statuses": ["refused"] * 3,
                "why": "refused"}
    monkeypatch.setattr(copilot.replay_mod, "burst", fake_burst)
    out = copilot.execute_action(
        {"action": "replay", "mode": "burst",
         "instance": {"method": "DELETE", "url": "https://h.test/api/1"}},
        _Backend(), apex_dir="/t", scope_gate=GATE, send_fn=lambda *a, **k: {})
    assert seen["confirm"] is False
    assert out["ok"] is False


def test_execute_burst_all_refused_is_not_ok(monkeypatch):
    """FIX B: a burst verdict where every shot was refused (statuses all 'refused')
    must not be reported as ok=True."""
    def fake_burst(inst, *, identity, scope_gate, send_fn, confirm=False):
        return {"vuln_class": "race", "mode": "burst", "n": 3, "successes": 0,
                "expected_max": 1, "signal": False, "confidence": "none",
                "statuses": ["refused", "refused", "refused"],
                "why": "3/3 concurrent burst requests succeeded"}
    monkeypatch.setattr(copilot.replay_mod, "burst", fake_burst)
    out = copilot.execute_action(
        {"action": "replay", "mode": "burst", "confirm": True,
         "instance": {"method": "DELETE", "url": "https://h.test/api/1"}},
        _Backend(), apex_dir="/t", scope_gate=GATE, send_fn=lambda *a, **k: {})
    assert out["ok"] is False


def test_execute_cross_without_confirm_passes_confirm_false(monkeypatch):
    """FIX 5: cross mode mirrors burst — confirm must come straight from
    action['confirm'], and the identities load by name."""
    seen = {}
    def fake_cross_burst(inst, *, owner_identity, other_identity, scope_gate, send_fn,
                         confirm=False):
        seen.update(owner=owner_identity, other=other_identity, confirm=confirm)
        return {"vuln_class": "idor", "mode": "cross", "statuses": ["refused"]}
    monkeypatch.setattr(copilot.replay_mod, "cross_burst", fake_cross_burst)
    monkeypatch.setattr(copilot.session_mod, "load", lambda apex_dir, name: {"name": name})
    out = copilot.execute_action(
        {"action": "replay", "mode": "cross", "identity": "userA", "other_identity": "userB",
         "instance": {"method": "DELETE", "url": "https://h.test/api/1"}},
        _Backend(), apex_dir="/t", scope_gate=GATE, send_fn=lambda *a, **k: {})
    assert seen["confirm"] is False
    assert seen["owner"] == {"name": "userA"}
    assert seen["other"] == {"name": "userB"}
    assert out["ok"] is False


def test_execute_burst_with_non_refused_shot_is_ok(monkeypatch):
    """FIX B counterpart: at least one non-refused shot means the race actually
    ran, so ok should be True even though some shots may have been refused."""
    def fake_burst(inst, *, identity, scope_gate, send_fn, confirm=False):
        return {"vuln_class": "race", "mode": "burst", "n": 3, "successes": 2,
                "expected_max": 1, "signal": True, "confidence": "strong",
                "statuses": ["refused", 200, 200],
                "why": "2/3 concurrent burst requests succeeded"}
    monkeypatch.setattr(copilot.replay_mod, "burst", fake_burst)
    out = copilot.execute_action(
        {"action": "replay", "mode": "burst", "confirm": True,
         "instance": {"method": "DELETE", "url": "https://h.test/api/1"}},
        _Backend(), apex_dir="/t", scope_gate=GATE, send_fn=lambda *a, **k: {})
    assert out["ok"] is True
