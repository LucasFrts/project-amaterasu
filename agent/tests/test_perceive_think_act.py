from amaterasu.agent.perceive_think_act import (
    Capture,
    Decision,
    RateTracker,
    _act,
    _analyze,
    _capture,
    default_jitter,
)


class _FakeBackend:
    def __init__(self, url="https://x.test/a", dom="<html>ok</html>",
                 network=None, fail=()):
        self._url = url
        self._dom = dom
        self._network = network if network is not None else [{"url": "/api", "status": 200}]
        self._fail = set(fail)
        self.since_seen = "unset"

    def current_url(self):
        if "current_url" in self._fail:
            raise RuntimeError("boom")
        return self._url

    def snapshot_dom(self):
        if "snapshot_dom" in self._fail:
            raise RuntimeError("boom")
        return self._dom

    def observe_network(self, since=None):
        self.since_seen = since
        if "observe_network" in self._fail:
            raise RuntimeError("boom")
        return self._network


def test_capture_builds_from_backend():
    fake = _FakeBackend()
    cap = _capture(fake, step_index=0)
    assert isinstance(cap, Capture)
    assert cap.url == "https://x.test/a"
    assert cap.dom == "<html>ok</html>"
    assert cap.network_tail == [{"url": "/api", "status": 200}]
    assert cap.step_index == 0


def test_capture_degrades_on_backend_exception():
    fake = _FakeBackend(fail={"snapshot_dom"})
    cap = _capture(fake, step_index=3)
    assert isinstance(cap, Capture)
    assert cap.dom == ""
    assert cap.url == "https://x.test/a"
    assert cap.network_tail == [{"url": "/api", "status": 200}]
    assert cap.step_index == 3


def test_capture_degrades_on_network_exception():
    fake = _FakeBackend(fail={"observe_network"})
    cap = _capture(fake, step_index=1)
    assert cap.network_tail == []
    assert cap.url == "https://x.test/a"
    assert cap.dom == "<html>ok</html>"


def test_capture_degrades_on_url_exception():
    fake = _FakeBackend(fail={"current_url"})
    cap = _capture(fake, step_index=2)
    assert cap.url == ""
    assert cap.dom == "<html>ok</html>"
    assert cap.network_tail == [{"url": "/api", "status": 200}]


def test_capture_passes_since_to_observe_network():
    fake = _FakeBackend()
    _capture(fake, step_index=0, since=42)
    assert fake.since_seen == 42


class _FakeProvider:
    def __init__(self, reply=None, exc=None):
        self._reply = reply
        self._exc = exc
        self.last_prompt = None

    def complete(self, prompt, *, model, max_turns, timeout, tools_on):
        self.last_prompt = prompt
        if self._exc is not None:
            raise self._exc
        return self._reply


def _capture_fixture():
    return Capture(url="https://x.test/a", dom="<html>ok</html>",
                    network_tail=[], step_index=0)


def test_analyze_parses_valid_decision():
    reply = (
        '```json\n'
        '{"action": "click", "target": "uid-5", "value": null, '
        '"rationale": "button looks promising", "confidence": 0.8, '
        '"new_knowledge": ["found a login form"]}\n'
        '```'
    )
    provider = _FakeProvider(reply=reply)
    decision = _analyze(_capture_fixture(), goal="find IDOR", history=[],
                        provider=provider, model="ds-flash")
    assert isinstance(decision, Decision)
    assert decision.action == "click"
    assert decision.target == "uid-5"
    assert decision.value is None
    assert decision.rationale == "button looks promising"
    assert decision.confidence == 0.8
    assert decision.new_knowledge == ["found a login form"]


def test_analyze_unparseable_reply_is_a_clean_stop():
    provider = _FakeProvider(reply="not json at all, just prose")
    decision = _analyze(_capture_fixture(), goal="find IDOR", history=[],
                        provider=provider, model="ds-flash")
    assert decision.action == "stop"
    assert decision.rationale


def test_analyze_provider_exception_is_a_clean_stop():
    provider = _FakeProvider(exc=RuntimeError("boom"))
    decision = _analyze(_capture_fixture(), goal="find IDOR", history=[],
                        provider=provider, model="ds-flash")
    assert decision.action == "stop"
    assert decision.rationale


def test_analyze_rejects_decision_missing_required_fields():
    reply = '```json\n{"rationale": "no action field", "confidence": 0.5}\n```'
    provider = _FakeProvider(reply=reply)
    decision = _analyze(_capture_fixture(), goal="find IDOR", history=[],
                        provider=provider, model="ds-flash")
    assert decision.action == "stop"
    assert decision.rationale


def test_analyze_prompt_mentions_non_linear_navigation():
    provider = _FakeProvider(reply='```json\n{"action": "stop", "rationale": "x", "confidence": 0.1}\n```')
    _analyze(_capture_fixture(), goal="find IDOR", history=[], provider=provider,
             model="ds-flash")
    assert "adjacent" in provider.last_prompt or "non-linear" in provider.last_prompt.lower()


def test_analyze_bounds_history_tail_in_prompt():
    provider = _FakeProvider(reply='```json\n{"action": "stop", "rationale": "x", "confidence": 0.1}\n```')
    history = [{"step": i} for i in range(20)]
    _analyze(_capture_fixture(), goal="find IDOR", history=history, provider=provider,
             model="ds-flash")
    assert "'step': 0}" not in provider.last_prompt
    assert "'step': 19}" in provider.last_prompt


class _FakeGate:
    def __init__(self, allowed=True):
        self._allowed = allowed
        self.calls = []

    def allows(self, host_or_url):
        self.calls.append(host_or_url)
        return self._allowed


class _ActBackend:
    def __init__(self, fail=(), call_log=None):
        self._fail = set(fail)
        self.calls = []
        self.call_log = call_log if call_log is not None else []

    def navigate(self, url):
        self.calls.append(("navigate", url))
        self.call_log.append("navigate")
        if "navigate" in self._fail:
            raise RuntimeError("backend boom")

    def click(self, uid):
        self.calls.append(("click", uid))
        self.call_log.append("click")
        if "click" in self._fail:
            raise RuntimeError("backend boom")

    def fill(self, uid, value):
        self.calls.append(("fill", uid, value))
        self.call_log.append("fill")
        if "fill" in self._fail:
            raise RuntimeError("backend boom")


def _nav_decision(target="https://x.test/a"):
    return Decision(action="navigate", target=target, value=None,
                    rationale="go", confidence=0.9, new_knowledge=[])


def test_act_blocks_out_of_scope_navigate():
    gate = _FakeGate(allowed=False)
    backend = _ActBackend()
    result = _act(_nav_decision(), backend, scope_gate=gate, jitter_fn=lambda: 0,
                   rate_tracker=RateTracker(), wander_state={})
    assert result["acted"] is False
    assert result["blocked_reason"] == "out-of-scope"
    assert backend.calls == []


def test_act_blocks_out_of_scope_submit():
    gate = _FakeGate(allowed=False)
    backend = _ActBackend()
    decision = Decision(action="submit", target="https://x.test/form-submit",
                        value=None, rationale="submit it", confidence=0.6,
                        new_knowledge=[])
    result = _act(decision, backend, scope_gate=gate, jitter_fn=lambda: 0,
                   rate_tracker=RateTracker(), wander_state={})
    assert result["acted"] is False
    assert result["blocked_reason"] == "out-of-scope"
    assert backend.calls == []


def test_act_scope_gate_exception_fails_closed():
    class _RaisingGate:
        def allows(self, host_or_url):
            raise RuntimeError("gate boom")

    backend = _ActBackend()
    result = _act(_nav_decision(), backend, scope_gate=_RaisingGate(),
                   jitter_fn=lambda: 0, rate_tracker=RateTracker(), wander_state={})
    assert result["acted"] is False
    assert result["blocked_reason"] == "out-of-scope"
    assert backend.calls == []


def test_act_executes_in_scope_navigate_and_sleeps():
    gate = _FakeGate(allowed=True)
    call_log = []
    backend = _ActBackend(call_log=call_log)

    def jitter_fn():
        call_log.append("jitter")
        return 0

    result = _act(_nav_decision("https://x.test/b"), backend, scope_gate=gate,
                   jitter_fn=jitter_fn, rate_tracker=RateTracker(), wander_state={})
    assert result["acted"] is True
    assert ("navigate", "https://x.test/b") in backend.calls
    assert call_log.index("jitter") < call_log.index("navigate")


def test_act_type_action_calls_fill():
    gate = _FakeGate(allowed=True)
    backend = _ActBackend()
    decision = Decision(action="type", target="uid1", value="hello",
                        rationale="fill it", confidence=0.7, new_knowledge=[])
    result = _act(decision, backend, scope_gate=gate, jitter_fn=lambda: 0,
                   rate_tracker=RateTracker(), wander_state={})
    assert result["acted"] is True
    assert ("fill", "uid1", "hello") in backend.calls


def test_act_backend_exception_is_a_failed_step_not_a_raise():
    gate = _FakeGate(allowed=True)
    backend = _ActBackend(fail={"navigate"})
    result = _act(_nav_decision(), backend, scope_gate=gate, jitter_fn=lambda: 0,
                   rate_tracker=RateTracker(), wander_state={})
    assert result["acted"] is False
    assert result["blocked_reason"] is not None
    assert "backend boom" in result["blocked_reason"]


def test_act_wait_and_stop_are_noops_not_refusals():
    gate = _FakeGate(allowed=True)
    backend = _ActBackend()
    for action in ("wait", "stop"):
        decision = Decision(action=action, target=None, value=None,
                            rationale="pause", confidence=0.5, new_knowledge=[])
        result = _act(decision, backend, scope_gate=gate, jitter_fn=lambda: 0,
                       rate_tracker=RateTracker(), wander_state={})
        assert result["acted"] is False
        assert result["blocked_reason"] is None
    assert backend.calls == []


def test_rate_tracker_blocks_4th_hit_in_window():
    tracker = RateTracker(k=3, window_s=300)
    key = ("navigate", "/a")
    for _ in range(3):
        tracker.record(key)
    assert tracker.allow(key) is False
    other_key = ("navigate", "/b")
    assert tracker.allow(other_key) is True


def test_rate_tracker_prunes_expired_hits():
    now = [0.0]
    tracker = RateTracker(k=3, window_s=300, now_fn=lambda: now[0])
    key = ("navigate", "/a")
    for _ in range(3):
        tracker.record(key)
    assert tracker.allow(key) is False
    now[0] = 301.0
    assert tracker.allow(key) is True


def test_act_refuses_action_whose_endpoint_is_rate_limited():
    gate = _FakeGate(allowed=True)
    backend = _ActBackend()
    tracker = RateTracker(k=3, window_s=300)
    target = "https://x.test/limited"
    key = ("navigate", target)
    for _ in range(3):
        tracker.record(key)
    result = _act(_nav_decision(target), backend, scope_gate=gate, jitter_fn=lambda: 0,
                   rate_tracker=tracker, wander_state={})
    assert result["acted"] is False
    assert result["blocked_reason"] is not None
    assert "rate" in result["blocked_reason"].lower()
    assert backend.calls == []


def test_default_jitter_returns_float_in_expected_ranges():
    import random

    random.seed(1)
    samples = [default_jitter() for _ in range(200)]
    assert all(isinstance(s, float) for s in samples)
    assert all(2 <= s <= 45 for s in samples)
    assert any(s > 6 for s in samples)
    assert any(s <= 6 for s in samples)
