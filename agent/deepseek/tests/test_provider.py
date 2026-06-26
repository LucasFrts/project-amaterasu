import json
import pytest

from amaterasu.agent.deepseek.provider import DeepSeekProvider, LimitHit
from amaterasu.agent.telemetry import EventLog


class _Fn:
    def __init__(self, name, arguments): self.name, self.arguments = name, arguments


class _TC:
    def __init__(self, id, name, arguments): self.id, self.function = id, _Fn(name, arguments)


class _Msg:
    def __init__(self, content=None, tool_calls=None, reasoning_content=None):
        self.content, self.tool_calls, self.reasoning_content = content, tool_calls, reasoning_content


class _Choice:
    def __init__(self, msg): self.message = msg


class _Resp:
    def __init__(self, msg): self.choices = [_Choice(msg)]


class _FakeClient:
    """Mimics client.chat.completions.create; scripts a sequence of messages."""
    def __init__(self, msgs, captured=None):
        self._msgs = iter(msgs)
        self.captured = captured if captured is not None else []
        self.chat = self
        self.completions = self

    def create(self, **kwargs):
        self.captured.append(kwargs)
        return _Resp(next(self._msgs))


def test_complete_returns_final_json_text():
    client = _FakeClient([_Msg(content='```json\n{"confirmed": true}\n```')])
    p = DeepSeekProvider(["api.t.com"], client=client)
    out = p.complete("hunt it", model="deepseek-v4-pro", max_turns=5, timeout=30)
    assert '"confirmed": true' in out


def test_thinking_disabled_by_default():
    client = _FakeClient([_Msg(content='```json\n{}\n```')])
    p = DeepSeekProvider(["api.t.com"], client=client)
    p.complete("write", model="deepseek-v4-flash", max_turns=2, timeout=30,
               thinking=None)
    body = client.captured[0]["extra_body"]["thinking"]["type"]
    assert body == "disabled"
    assert "reasoning_effort" not in client.captured[0]


def test_thinking_enabled_high_when_passed():
    client = _FakeClient([_Msg(content='```json\n{}\n```')])
    p = DeepSeekProvider(["api.t.com"], client=client)
    p.complete("check", model="deepseek-v4-pro", max_turns=2, timeout=30,
               thinking=(True, "high"))
    assert client.captured[0]["extra_body"]["thinking"]["type"] == "enabled"
    assert client.captured[0]["reasoning_effort"] == "high"


def test_api_limit_returns_empty_and_emits_limit_hit(tmp_path):
    class _BoomClient(_FakeClient):
        def create(self, **kwargs):
            raise LimitHit("insufficient balance")
    log = EventLog(tmp_path)
    p = DeepSeekProvider(["api.t.com"], client=_BoomClient([]), event_log=log)
    out = p.complete("x", model="deepseek-v4-pro", max_turns=2, timeout=30)
    assert out == ""
    rec = json.loads((tmp_path / "events.jsonl").read_text().splitlines()[0])
    assert rec["type"] == "limit_hit"


def test_bridge_not_closed_by_complete():
    """complete() does NOT close the bridge (provider reuse across phases)."""
    close_calls = []

    class _FakeBridge:
        def close(self):
            close_calls.append(True)

        def schemas(self):
            return []

    client = _FakeClient([_Msg(content='```json\n{"ok": true}\n```')])
    p = DeepSeekProvider(["api.t.com"], client=client)
    # Inject the fake bridge directly after construction (bypasses mcp_config path)
    p._bridge = _FakeBridge()
    p._executor._mcp = p._bridge

    p.complete("test", model="deepseek-v4-pro", max_turns=2, timeout=30)
    assert close_calls == [], "bridge.close() must NOT be called by complete()"


def test_explicit_provider_close_closes_bridge():
    """Calling provider.close() explicitly closes the bridge."""
    close_calls = []

    class _FakeBridge:
        def close(self):
            close_calls.append(True)

        def schemas(self):
            return []

    client = _FakeClient([_Msg(content='```json\n{"ok": true}\n```')])
    p = DeepSeekProvider(["api.t.com"], client=client)
    p._bridge = _FakeBridge()
    p._executor._mcp = p._bridge

    # Confirm bridge is not closed before explicit close
    assert close_calls == []
    # Now close explicitly
    p.close()
    assert close_calls == [True], "provider.close() must close the bridge"


def test_provider_uses_injected_shell_exec_for_shell_tool():
    """An in-scope shell tool call routes to the provider's injected shell_exec,
    not the host default — proves the docker sandbox wiring is reachable."""
    ran = []
    # Turn 1: assistant issues an in-scope shell tool call. Turn 2: final json.
    client = _FakeClient([
        _Msg(tool_calls=[_TC("c1", "shell",
                             '{"command": "curl https://api.t.com/x"}')]),
        _Msg(content='```json\n{"ok": true}\n```'),
    ])
    p = DeepSeekProvider(["api.t.com"], client=client,
                         shell_exec=lambda c: ran.append(c) or "INJECTED")
    out = p.complete("hunt", model="deepseek-v4-pro", max_turns=5, timeout=30)
    assert ran == ["curl https://api.t.com/x"]
    assert '"ok": true' in out


def test_sequential_complete_calls_reuse_bridge(tmp_path):
    """Two sequential complete() calls both succeed without closing bridge between them."""
    close_calls = []

    class _FakeBridge:
        def close(self):
            close_calls.append(True)

        def schemas(self):
            return []

    # Two successful responses for two complete() calls
    client = _FakeClient([
        _Msg(content='```json\n{"result": "first"}\n```'),
        _Msg(content='```json\n{"result": "second"}\n```')
    ])
    p = DeepSeekProvider(["api.t.com"], client=client)
    p._bridge = _FakeBridge()
    p._executor._mcp = p._bridge

    # First complete()
    out1 = p.complete("test 1", model="deepseek-v4-pro", max_turns=2, timeout=30)
    assert '"result": "first"' in out1
    assert close_calls == [], "bridge should not be closed after first complete()"

    # Second complete() on same provider (reuse)
    out2 = p.complete("test 2", model="deepseek-v4-pro", max_turns=2, timeout=30)
    assert '"result": "second"' in out2
    assert close_calls == [], "bridge should still not be closed after second complete()"

    # Now explicit close
    p.close()
    assert close_calls == [True], "bridge is closed only by explicit provider.close()"
