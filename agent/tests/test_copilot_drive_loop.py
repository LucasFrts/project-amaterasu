from amaterasu.agent import copilot
from amaterasu.agent.scope_gate import ScopeGate


class _Backend:
    def __init__(self, current_url=""):
        self.calls = []
        self._current_url = current_url
    def snapshot_dom(self):
        return "SNAP"
    def observe_network(self):
        return []
    def navigate(self, url):
        self.calls.append(url)
    def click(self, uid):
        self.calls.append(uid)
    def get_request(self, ref):
        return {}
    def current_url(self):
        return self._current_url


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
        _Backend(current_url="https://h.test/a"), apex_dir="/t", in_scope_fn=GATE.allows,
        origin_apex="h.test", scope_gate=GATE, provider=prov, goal="g",
        control_fn=lambda: True, now_fn=lambda: 0.0)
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


def test_loop_stops_on_click_driven_out_of_scope_nav():
    """T4 regression: execute_action's click branch hardcodes landed_url="" (a
    click's destination is unknowable pre-action), so the OLD audit (keyed off
    landed_url) never fired for a click that navigates out of scope. The audit
    must key off the backend's REAL current_url() instead."""
    prov = _ScriptProvider([{"action": "click", "uid": "u1", "why": "go"},
                            {"action": "navigate", "url": "https://h.test/should-not-run"}])
    b = _Backend(current_url="https://evil.test/x")   # click lands here
    out = copilot.drive_loop(
        b, apex_dir="/t", in_scope_fn=GATE.allows, origin_apex="h.test",
        scope_gate=GATE, provider=prov, goal="g", control_fn=lambda: True,
        now_fn=lambda: 0.0)
    assert out["stopped"] == "out-of-scope-nav"
    assert out["steps"] == 1                      # stopped right after the click
    assert b.calls == ["u1"]                       # the second (navigate) action never ran


def test_loop_stops_on_unknown_current_url_after_click():
    """FIX 3: a page-changing action (click) whose post-action current_url() is
    empty (error page / about:blank / snapshot drift) must fail-closed — we
    cannot confirm the landing is in scope, so stop rather than keep driving."""
    prov = _ScriptProvider([{"action": "click", "uid": "u1", "why": "go"},
                            {"action": "navigate", "url": "https://h.test/should-not-run"}])
    b = _Backend(current_url="")   # click lands somewhere unparseable
    out = copilot.drive_loop(
        b, apex_dir="/t", in_scope_fn=GATE.allows, origin_apex="h.test",
        scope_gate=GATE, provider=prov, goal="g", control_fn=lambda: True,
        now_fn=lambda: 0.0)
    assert out["stopped"] == "nav-audit-unknown"
    assert out["steps"] == 1
    assert b.calls == ["u1"]


def test_loop_navigate_with_good_current_url_proceeds():
    """Positive counterpart: in-scope navigate whose current_url() returns a
    good in-scope URL must still proceed (not falsely treated as unknown)."""
    prov = _ScriptProvider([{"action": "navigate", "url": "https://h.test/a"},
                            {"action": "done", "why": "met"}])
    b = _Backend(current_url="https://h.test/a")
    out = copilot.drive_loop(
        b, apex_dir="/t", in_scope_fn=GATE.allows, origin_apex="h.test",
        scope_gate=GATE, provider=prov, goal="g", control_fn=lambda: True,
        now_fn=lambda: 0.0)
    assert out["stopped"] == "done"
    assert "https://h.test/a" in out["visited"]


def test_loop_bounded_by_max_steps():
    # provider always says navigate in-scope -> never 'done' -> the bound must stop it
    prov = _ScriptProvider([{"action": "navigate", "url": "https://h.test/a"}] * 100)
    out = copilot.drive_loop(
        _Backend(current_url="https://h.test/a"), apex_dir="/t", in_scope_fn=GATE.allows,
        origin_apex="h.test", scope_gate=GATE, provider=prov, goal="g",
        control_fn=lambda: True, now_fn=lambda: 0.0, max_steps=3)
    assert out["stopped"] == "bounded" and out["steps"] == 3
