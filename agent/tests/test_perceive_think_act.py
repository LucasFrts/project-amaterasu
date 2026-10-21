from amaterasu.agent.perceive_think_act import Capture, _capture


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
