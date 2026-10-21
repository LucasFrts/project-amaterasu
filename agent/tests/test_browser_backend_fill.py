import json

from amaterasu.agent.browser_backend import AgentBrowserBackend, CDPBackend, LightpandaBackend
from amaterasu.agent.lightpanda_browser import LightpandaSession


class _FakeLive:
    """Records (tool, args) — same shape as test_browser_backend.py's fixture."""
    def __init__(self, texts=None):
        self.texts = texts or {}
        self.calls = []

    def call(self, name, args):
        self.calls.append((name, args))
        return self.texts.get(name, "")


class _FakeSession:
    """Records (name, args) for the agent-browser session seam."""
    def __init__(self):
        self.calls = []

    def call(self, name, args):
        self.calls.append((name, args))
        return ""


class _FakeLightpandaSession:
    """Spy for the LightpandaSession seam used by LightpandaBackend."""
    def __init__(self):
        self.fill_calls = []

    def fill(self, uid, value):
        self.fill_calls.append((uid, value))


def test_cdp_backend_fill_calls_live_fill_tool():
    live = _FakeLive()
    CDPBackend(live).fill("uid1", "hello")
    assert live.calls == [("fill", {"uid": "uid1", "value": "hello"})]


def test_agent_browser_backend_fill_calls_session():
    session = _FakeSession()
    AgentBrowserBackend(session).fill("uid1", "hello")
    assert session.calls == [("agent_browser_fill", {"selector": "uid1", "value": "hello"})]


def test_lightpanda_backend_fill_delegates_to_session():
    session = _FakeLightpandaSession()
    LightpandaBackend(session).fill("uid1", "hello")
    assert session.fill_calls == [("uid1", "hello")]


def test_lightpanda_session_fill_evaluates_scoped_value_setter(monkeypatch):
    # Mirrors LightpandaSession.click: one fixed Runtime.evaluate script with the
    # selector and value JSON-encoded in, so neither can break out of the literal.
    sess = LightpandaSession("wss://unused")
    seen = []
    monkeypatch.setattr(sess, "evaluate", lambda expr: seen.append(expr))
    sess.fill('input[name="q"]', "a'b\"c</script>")
    assert len(seen) == 1
    script = seen[0]
    assert json.dumps('input[name="q"]') in script
    assert json.dumps("a'b\"c</script>") in script
    assert "dispatchEvent" in script
