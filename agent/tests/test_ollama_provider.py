import pytest
from types import SimpleNamespace

from amaterasu.agent.deepseek.provider import DeepSeekProvider
from amaterasu.agent.ollama_provider import HybridProvider, OllamaProvider


class _Fn:
    def __init__(self, name, arguments): self.name, self.arguments = name, arguments


class _TC:
    def __init__(self, id, name, arguments): self.id, self.function = id, _Fn(name, arguments)


class _Msg:
    def __init__(self, content=None, tool_calls=None):
        self.content, self.tool_calls = content, tool_calls


class _Choice:
    def __init__(self, msg): self.message = msg


class _Resp:
    def __init__(self, msg, usage=None):
        self.choices = [_Choice(msg)]
        self.usage = usage


class _FakeOllamaClient:
    """Mimics client.chat.completions.create; scripts a sequence of messages,
    or raises if constructed with raise_exc."""
    def __init__(self, msgs=None, raise_exc=None, captured=None):
        self._msgs = iter(msgs or [])
        self._raise_exc = raise_exc
        self.captured = captured if captured is not None else []
        self.chat = self
        self.completions = self

    def create(self, **kwargs):
        self.captured.append(kwargs)
        if self._raise_exc:
            raise self._raise_exc
        return _Resp(next(self._msgs), usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5))


def _deepseek(client=None):
    # shell_exec injected so construction never touches docker (matches
    # existing DeepSeekProvider test pattern in agent/deepseek/tests/test_provider.py)
    return DeepSeekProvider(["api.t.com"], client=client,
                            shell_exec=lambda *a, **k: ("", 0))


def test_cheap_model_success_never_calls_deepseek():
    ollama_client = _FakeOllamaClient([_Msg(content='```json\n{"ok": true}\n```')])
    ds = _deepseek(client=_FakeOllamaClient([_Msg(content="SHOULD NOT BE CALLED")]))
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       client=ollama_client)
    out = p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert '"ok": true' in out
    assert ollama_client.captured[0]["model"] == "qwen3.5:9b"


def test_cheap_model_exception_falls_back_to_deepseek_same_model():
    ollama_client = _FakeOllamaClient(raise_exc=ConnectionError("refused"))
    ds_client = _FakeOllamaClient([_Msg(content='```json\n{"fallback": true}\n```')])
    ds = _deepseek(client=ds_client)
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       client=ollama_client)
    out = p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert '"fallback": true' in out
    assert ds_client.captured[0]["model"] == "deepseek-v4-flash"


def test_cheap_model_empty_result_falls_back_to_deepseek():
    ollama_client = _FakeOllamaClient([_Msg(content="")])
    ds_client = _FakeOllamaClient([_Msg(content='```json\n{"fallback": true}\n```')])
    ds = _deepseek(client=ds_client)
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       client=ollama_client)
    out = p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert '"fallback": true' in out


def test_non_cheap_model_never_touches_ollama():
    ollama_client = _FakeOllamaClient([_Msg(content="SHOULD NOT BE CALLED")])
    ds_client = _FakeOllamaClient([_Msg(content='```json\n{"pro": true}\n```')])
    ds = _deepseek(client=ds_client)
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       client=ollama_client)
    out = p.complete("cve analyst pass", model="deepseek-v4-pro", max_turns=5,
                     timeout=30)
    assert '"pro": true' in out
    assert ollama_client.captured == []


def test_tool_call_round_trips_through_shared_executor():
    ran = []
    ds = DeepSeekProvider(["api.t.com"],
                          client=_FakeOllamaClient([_Msg(content="unused")]),
                          shell_exec=lambda c: ran.append(c) or "INJECTED")
    ollama_client = _FakeOllamaClient([
        _Msg(tool_calls=[_TC("c1", "shell", '{"command": "curl https://api.t.com/x"}')]),
        _Msg(content='```json\n{"ok": true}\n```'),
    ])
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       client=ollama_client)
    out = p.complete("hunt", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert ran == ["curl https://api.t.com/x"]
    assert '"ok": true' in out


def test_event_log_setter_cascades_to_wrapped_deepseek():
    ds = _deepseek()
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b")
    assert p.event_log is None
    log = object()
    p.event_log = log
    assert ds.event_log is log


def test_close_forwards_to_wrapped_deepseek():
    calls = []
    ds = _deepseek()
    ds.close = lambda: calls.append("closed")
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b")
    p.close()
    assert calls == ["closed"]


def test_last_cost_usd_and_thoughts_reflect_ollama_served_call():
    ollama_client = _FakeOllamaClient([_Msg(content='```json\n{"ok": true}\n```')])
    ds = _deepseek()
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       client=ollama_client)
    p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    # qwen3.5:9b (local Ollama model) has no entry in LLM_PRICING_PER_1M, so
    # llm_cost_usd correctly returns None (local inference is free) — same
    # behavior as the pre-existing (discarded) cost_usd computed in
    # _emit_llm_call. What matters is the read-through is populated at all.
    assert p.last_cost_usd == ds.last_cost_usd
    assert p.last_thoughts == ds.last_thoughts
    assert p.last_thoughts == []


def test_last_cost_usd_and_thoughts_reflect_deepseek_fallback_call():
    ollama_client = _FakeOllamaClient(raise_exc=ConnectionError("refused"))
    ds_client = _FakeOllamaClient([_Msg(content='```json\n{"fallback": true}\n```')])
    ds = _deepseek(client=ds_client)
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       client=ollama_client)
    p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert p.last_cost_usd == ds.last_cost_usd
    assert p.last_thoughts == ds.last_thoughts


def test_emit_llm_call_includes_thoughts_detail():
    events = []
    ollama_client = _FakeOllamaClient([_Msg(content='```json\n{"ok": true}\n```')])
    ds = _deepseek()
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       client=ollama_client,
                       event_log=SimpleNamespace(emit=lambda *a, **k: events.append(k),
                                                  _current_host=None, _current_phase=None))
    p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert events, "expected an llm_call event to be emitted"
    assert "thoughts" in events[0]["detail"]


def test_ollama_provider_cheap_model_routes_to_ollama():
    ollama_client = _FakeOllamaClient([_Msg(content='```json\n{"ok": true}\n```')])
    ds = _deepseek()
    p = OllamaProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       client=ollama_client)
    out = p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert '"ok": true' in out
    assert ollama_client.captured[0]["model"] == "qwen3.5:9b"


def test_ollama_provider_mid_model_still_routes_to_ollama():
    # The key behavioral delta vs HybridProvider: no tier check, so even a
    # MID-tier model id (deepseek-v4-pro) still goes to Ollama, never DeepSeek.
    ollama_client = _FakeOllamaClient([_Msg(content='```json\n{"pro-on-ollama": true}\n```')])
    ds_client = _FakeOllamaClient([_Msg(content="SHOULD NOT BE CALLED")])
    ds = _deepseek(client=ds_client)
    p = OllamaProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       client=ollama_client)
    out = p.complete("cve analyst pass", model="deepseek-v4-pro", max_turns=5,
                     timeout=30)
    assert '"pro-on-ollama": true' in out
    assert ds_client.captured == []


def test_ollama_provider_exception_propagates():
    ollama_client = _FakeOllamaClient(raise_exc=ConnectionError("refused"))
    ds_client = _FakeOllamaClient([_Msg(content="SHOULD NOT BE CALLED")])
    ds = _deepseek(client=ds_client)
    p = OllamaProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       client=ollama_client)
    with pytest.raises(ConnectionError, match="refused"):
        p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert ds_client.captured == []


def test_ollama_provider_empty_result_returned_as_is():
    ollama_client = _FakeOllamaClient([_Msg(content="")])
    ds_client = _FakeOllamaClient([_Msg(content="SHOULD NOT BE CALLED")])
    ds = _deepseek(client=ds_client)
    p = OllamaProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       client=ollama_client)
    out = p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert out == ""
    assert ds_client.captured == []


def test_ollama_provider_tool_call_round_trips_through_shared_executor():
    ran = []
    ds = DeepSeekProvider(["api.t.com"],
                          client=_FakeOllamaClient([_Msg(content="unused")]),
                          shell_exec=lambda c: ran.append(c) or "INJECTED")
    ollama_client = _FakeOllamaClient([
        _Msg(tool_calls=[_TC("c1", "shell", '{"command": "curl https://api.t.com/x"}')]),
        _Msg(content='```json\n{"ok": true}\n```'),
    ])
    p = OllamaProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       client=ollama_client)
    out = p.complete("hunt", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert ran == ["curl https://api.t.com/x"]
    assert '"ok": true' in out


def test_ollama_provider_close_and_last_cost_usd_delegate_to_wrapped_deepseek():
    calls = []
    ds = _deepseek()
    ds.close = lambda: calls.append("closed")
    p = OllamaProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b")
    p.close()
    assert calls == ["closed"]

    ollama_client = _FakeOllamaClient([_Msg(content='```json\n{"ok": true}\n```')])
    ds2 = _deepseek()
    p2 = OllamaProvider(ds2, base_url="http://x:11434/v1", model="qwen3.5:9b",
                        client=ollama_client)
    p2.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert p2.last_cost_usd == ds2.last_cost_usd
    assert p2.last_thoughts == ds2.last_thoughts
