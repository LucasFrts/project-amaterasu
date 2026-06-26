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


def test_bridge_close_called_after_complete():
    """close() is invoked in the finally block of complete(), even on success."""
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
    assert close_calls == [True], "bridge.close() must be called exactly once after complete()"


def test_bridge_close_called_on_limit_hit(tmp_path):
    """close() is also invoked when complete() returns '' due to LimitHit."""
    close_calls = []

    class _FakeBridge:
        def close(self):
            close_calls.append(True)

        def schemas(self):
            return []

    class _BoomClient(_FakeClient):
        def create(self, **kwargs):
            raise LimitHit("out of balance")

    log = EventLog(tmp_path)
    p = DeepSeekProvider(["api.t.com"], client=_BoomClient([]), event_log=log)
    p._bridge = _FakeBridge()
    p._executor._mcp = p._bridge

    out = p.complete("x", model="deepseek-v4-pro", max_turns=2, timeout=30)
    assert out == ""
    assert close_calls == [True], "bridge.close() must be called even when LimitHit is raised"
