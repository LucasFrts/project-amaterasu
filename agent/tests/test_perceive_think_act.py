from amaterasu.agent.perceive_think_act import Capture, Decision, _analyze, _capture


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
