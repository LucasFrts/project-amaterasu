import json
import pytest
from types import SimpleNamespace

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
    recs = [json.loads(l) for l in (tmp_path / "events.jsonl").read_text().splitlines()]
    # llm_call_start opens before the request even though the call then
    # raises; this except block closes ITS OWN call_id with llm_call_aborted
    # (never a bare dangling start) before returning.
    assert [r["type"] for r in recs] == ["llm_call_start", "limit_hit", "llm_call_aborted"]
    starts = [r for r in recs if r["type"] == "llm_call_start"]
    aborted = [r for r in recs if r["type"] == "llm_call_aborted"]
    assert starts[0]["detail"]["call_id"] == aborted[0]["detail"]["call_id"]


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


class _RecLog:
    """Minimal in-memory event log stub for provider emit tests."""
    def __init__(self):
        self.events = []
        self._current_phase = "hunt"
        self._current_host = "api.x"

    def emit(self, type, *, host=None, phase=None, detail=None, parent=None,
             agent_id=None):
        self.events.append({"type": type, "host": host, "phase": phase, "detail": detail or {}})
        return "e0"


def test_complete_emits_llm_call_start_then_end_with_same_call_id(monkeypatch):
    log = _RecLog()
    prov = DeepSeekProvider([], client=_FakeClient([]), event_log=log)

    def fake_run_loop(create_fn, executor, messages, *, max_turns, timeout,
                      usage_sink=None, **kw):
        return "result"

    monkeypatch.setattr("amaterasu.agent.deepseek.provider.run_loop", fake_run_loop)
    prov.complete("hi", model="deepseek-chat")
    starts = [e for e in log.events if e["type"] == "llm_call_start"]
    ends = [e for e in log.events if e["type"] == "llm_call"]
    assert len(starts) == len(ends) == 1
    assert starts[0]["detail"]["call_id"] == ends[0]["detail"]["call_id"]


def test_complete_emits_llm_call_start_even_when_run_loop_raises(monkeypatch):
    log = _RecLog()
    prov = DeepSeekProvider([], client=_FakeClient([]), event_log=log)

    def fake_run_loop(create_fn, executor, messages, *, max_turns, timeout,
                      usage_sink=None, **kw):
        raise LimitHit("insufficient balance")

    monkeypatch.setattr("amaterasu.agent.deepseek.provider.run_loop", fake_run_loop)
    prov.complete("hi", model="deepseek-chat")
    assert any(e["type"] == "llm_call_start" for e in log.events)
    assert not any(e["type"] == "llm_call" for e in log.events)


def test_complete_emits_llm_call_summed(monkeypatch):
    """complete() emits one llm_call event that sums token usage across all turns."""
    log = _RecLog()
    prov = DeepSeekProvider([], event_log=log, client=_FakeClient([]))

    def fake_run_loop(create_fn, executor, messages, *, max_turns, timeout,
                      usage_sink=None, **kw):
        if usage_sink is not None:
            usage_sink.append(SimpleNamespace(prompt_tokens=100, completion_tokens=40))
            usage_sink.append(SimpleNamespace(prompt_tokens=50, completion_tokens=20))
        return "result"

    monkeypatch.setattr("amaterasu.agent.deepseek.provider.run_loop", fake_run_loop)
    out = prov.complete("hi", model="deepseek-chat")
    assert out == "result"
    calls = [e for e in log.events if e["type"] == "llm_call"]
    assert len(calls) == 1
    assert calls[0]["detail"]["input_tokens"] == 150
    assert calls[0]["detail"]["output_tokens"] == 60
    assert calls[0]["detail"]["model"] == "deepseek-chat"
    assert calls[0]["detail"]["cost_usd"] is None
    assert calls[0]["detail"]["num_turns"] == 2
    # host/phase should be threaded from _event_log context
    assert calls[0]["host"] == "api.x"
    assert calls[0]["phase"] == "hunt"


def test_complete_emits_thoughts_on_llm_call(monkeypatch):
    """complete() attaches the accumulated thoughts_sink to the llm_call event."""
    log = _RecLog()
    prov = DeepSeekProvider([], event_log=log, client=_FakeClient([]))

    def fake_run_loop(create_fn, executor, messages, *, max_turns, timeout,
                      usage_sink=None, thoughts_sink=None, **kw):
        if thoughts_sink is not None:
            thoughts_sink.append({"text": "checking login", "reasoning": "why",
                                  "tool_calls": [{"name": "shell", "args": "curl ..."}]})
        return "result"

    monkeypatch.setattr("amaterasu.agent.deepseek.provider.run_loop", fake_run_loop)
    prov.complete("hi", model="deepseek-chat")
    calls = [e for e in log.events if e["type"] == "llm_call"]
    assert calls[0]["detail"]["thoughts"] == [
        {"text": "checking login", "reasoning": "why",
         "tool_calls": [{"name": "shell", "args": "curl ..."}]}]


def test_complete_caps_thoughts_to_last_15_turns(monkeypatch):
    """Only the most recent 15 turns survive onto the llm_call event."""
    log = _RecLog()
    prov = DeepSeekProvider([], event_log=log, client=_FakeClient([]))

    def fake_run_loop(create_fn, executor, messages, *, max_turns, timeout,
                      usage_sink=None, thoughts_sink=None, **kw):
        if thoughts_sink is not None:
            for i in range(20):
                thoughts_sink.append({"text": f"turn {i}", "reasoning": "", "tool_calls": []})
        return "result"

    monkeypatch.setattr("amaterasu.agent.deepseek.provider.run_loop", fake_run_loop)
    prov.complete("hi", model="deepseek-chat")
    calls = [e for e in log.events if e["type"] == "llm_call"]
    thoughts = calls[0]["detail"]["thoughts"]
    assert len(thoughts) == 15
    assert thoughts[0]["text"] == "turn 5"    # oldest 5 dropped
    assert thoughts[-1]["text"] == "turn 19"  # most recent kept


def test_complete_thoughts_empty_when_no_tool_calls(monkeypatch):
    """A plain no-tool-call reply yields thoughts=[] (no synthetic entry)."""
    log = _RecLog()
    prov = DeepSeekProvider([], event_log=log, client=_FakeClient([]))

    def fake_run_loop(create_fn, executor, messages, *, max_turns, timeout,
                      usage_sink=None, thoughts_sink=None, **kw):
        return "result"   # thoughts_sink stays empty — no tool-calling turn happened

    monkeypatch.setattr("amaterasu.agent.deepseek.provider.run_loop", fake_run_loop)
    prov.complete("hi", model="deepseek-chat")
    calls = [e for e in log.events if e["type"] == "llm_call"]
    assert calls[0]["detail"]["thoughts"] == []


def test_complete_no_llm_call_on_limit_hit(monkeypatch):
    """When LimitHit is raised, no llm_call event is emitted (only limit_hit)."""
    log = _RecLog()
    prov = DeepSeekProvider([], event_log=log, client=_FakeClient([]))

    def fake_run_loop(create_fn, executor, messages, *, max_turns, timeout,
                      usage_sink=None, **kw):
        raise LimitHit("insufficient balance")

    monkeypatch.setattr("amaterasu.agent.deepseek.provider.run_loop", fake_run_loop)
    out = prov.complete("hi", model="deepseek-chat")
    assert out == ""
    assert not any(e["type"] == "llm_call" for e in log.events)
    assert any(e["type"] == "limit_hit" for e in log.events)


def test_complete_closes_llm_call_start_on_non_limithit_exception(monkeypatch):
    """I2: a network/decode/client-timeout error (anything other than
    LimitHit) must still close the call_id, not leave it dangling until
    liveness's 1800s defense-in-depth ceiling. The old code only closed
    on LimitHit."""
    log = _RecLog()
    prov = DeepSeekProvider([], client=_FakeClient([]), event_log=log)

    def fake_run_loop(create_fn, executor, messages, *, max_turns, timeout,
                      usage_sink=None, **kw):
        raise ConnectionError("network blew up")

    monkeypatch.setattr("amaterasu.agent.deepseek.provider.run_loop", fake_run_loop)
    with pytest.raises(ConnectionError):
        prov.complete("hi", model="deepseek-chat")

    starts = [e for e in log.events if e["type"] == "llm_call_start"]
    aborted = [e for e in log.events if e["type"] == "llm_call_aborted"]
    assert len(starts) == len(aborted) == 1
    assert starts[0]["detail"]["call_id"] == aborted[0]["detail"]["call_id"]


def test_complete_no_emit_when_no_event_log(monkeypatch):
    """No error when event_log is None (default)."""
    prov = DeepSeekProvider([], client=_FakeClient([]))

    def fake_run_loop(create_fn, executor, messages, *, max_turns, timeout,
                      usage_sink=None, **kw):
        if usage_sink is not None:
            usage_sink.append(SimpleNamespace(prompt_tokens=5, completion_tokens=3))
        return "ok"

    monkeypatch.setattr("amaterasu.agent.deepseek.provider.run_loop", fake_run_loop)
    out = prov.complete("hi", model="deepseek-chat")
    assert out == "ok"   # no AttributeError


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


@pytest.mark.builds_client
def test_build_client_sets_request_timeout(monkeypatch):
    import amaterasu.agent.deepseek.provider as prov
    from amaterasu.agent.config import DS_API_TIMEOUT
    captured = {}

    class _FakeOpenAI:
        def __init__(self, *a, **kw):
            captured.update(kw)

    import openai
    monkeypatch.setattr(openai, "OpenAI", _FakeOpenAI)
    monkeypatch.setattr(prov, "load_env", lambda: None, raising=False)
    prov._build_client()
    assert captured.get("timeout") == DS_API_TIMEOUT


def test_emit_llm_call_captures_cache_tokens():
    """_emit_llm_call sums prompt_cache_hit/miss_tokens into the llm_call detail."""
    log = _RecLog()
    prov = DeepSeekProvider([], event_log=log, client=_FakeClient([]))
    usage_sink = [SimpleNamespace(prompt_tokens=100, completion_tokens=10,
                                   prompt_cache_hit_tokens=80, prompt_cache_miss_tokens=20)]
    prov._emit_llm_call("deepseek-chat", usage_sink, [])
    calls = [e for e in log.events if e["type"] == "llm_call"]
    assert calls[0]["detail"]["cache_hit_tokens"] == 80
    assert calls[0]["detail"]["cache_miss_tokens"] == 20


def test_emit_llm_call_cache_absent_defaults_zero():
    """Usage objects without cache attrs (e.g. test doubles) default to 0, no raise."""
    log = _RecLog()
    prov = DeepSeekProvider([], event_log=log, client=_FakeClient([]))
    usage_sink = [SimpleNamespace(prompt_tokens=100, completion_tokens=10)]
    prov._emit_llm_call("deepseek-chat", usage_sink, [])
    calls = [e for e in log.events if e["type"] == "llm_call"]
    assert calls[0]["detail"]["cache_hit_tokens"] == 0
    assert calls[0]["detail"]["cache_miss_tokens"] == 0


def test_complete_records_last_thoughts_and_cost(monkeypatch):
    # inject a fake shell_exec so construction never touches docker
    prov = DeepSeekProvider(["t.com"], shell_exec=lambda *a, **k: ("", 0))
    # Inject a create_fn that returns one final (no-tool) message.
    monkeypatch.setattr(prov, "_make_create_fn",
                        lambda model, tools, thinking: (lambda messages: _Msg("```json\n{}\n```")))
    monkeypatch.setattr(prov._executor, "schemas", lambda: [])
    text = prov.complete("hi", model="deepseek-v4-pro")
    assert isinstance(prov.last_thoughts, list)
    assert hasattr(prov, "last_cost_usd")


# -- Task 6 round 2: the WHOLE-BRIDGE construction failure must not be silent --
#
# Three independent reviewers proved live that an mcp_config whose McpBridge
# construction raises (unparseable JSON, or a registry shape McpBridge itself
# cannot recover from) was swallowed by a bare `except Exception: print(...)`
# in DeepSeekProvider.__init__ -- `self._bridge` stayed None and NOTHING ever
# reached events.jsonl, no matter when a real EventLog attached afterwards,
# because the only code that emits mcp_server_skipped/human_needed lived
# INSIDE McpBridge, which never finished building. Every test here fails red
# against the pre-fix provider (bare print(), no provider-level buffer).

def test_unparseable_mcp_config_buffers_and_drains_human_needed_alarm(tmp_path):
    """Truncated/invalid JSON in mcp_config raises json.JSONDecodeError inside
    DeepSeekProvider.__init__, BEFORE McpBridge is ever constructed -- so
    McpBridge's own buffering (_pending_events/_record_or_emit) never runs.
    The provider itself must buffer a critical human_needed record and drain
    it once a real EventLog attaches post-construction (the real
    orchestrator ordering: `provider.event_log = elog` after `_make_provider`
    built the provider with no event_log kwarg)."""
    mcp_config = tmp_path / "mcp.json"
    mcp_config.write_text('{"mcpServers": {"arsenal": {"command"')  # truncated
    prov = DeepSeekProvider(["api.t.com"], mcp_config=str(mcp_config),
                            allowed_tools=["mcp__arsenal__sqlmap"])
    assert prov._bridge is None
    log = _RecLog()
    prov.event_log = log                # production ordering: wired in after construction
    alarms = [e["detail"] for e in log.events if e["type"] == "human_needed"]
    assert len(alarms) == 1
    assert alarms[0]["reason"] == "mcp_bridge_unavailable"
    assert alarms[0]["severity"] == "critical"
    skipped = [e["detail"] for e in log.events if e["type"] == "mcp_server_skipped"]
    assert len(skipped) == 1
    assert skipped[0]["server"] == "*"
    assert skipped[0]["reason"] == "bridge-unavailable"


def test_unparseable_mcp_config_emits_immediately_when_log_passed_at_construction(tmp_path):
    """The other wiring order -- event_log passed straight into the
    constructor -- must emit immediately rather than only buffering."""
    mcp_config = tmp_path / "mcp.json"
    mcp_config.write_text('not json at all')
    log = _RecLog()
    DeepSeekProvider(["api.t.com"], mcp_config=str(mcp_config), event_log=log)
    alarms = [e["detail"] for e in log.events if e["type"] == "human_needed"]
    assert len(alarms) == 1
    assert alarms[0]["reason"] == "mcp_bridge_unavailable"


def test_missing_mcp_config_file_also_surfaces_the_alarm(tmp_path):
    """open() itself raising (FileNotFoundError) is the same whole-bridge
    failure shape and must be buffered/drained the same way."""
    missing = tmp_path / "does-not-exist.json"
    prov = DeepSeekProvider(["api.t.com"], mcp_config=str(missing))
    log = _RecLog()
    prov.event_log = log
    alarms = [e["detail"] for e in log.events if e["type"] == "human_needed"]
    assert len(alarms) == 1
    assert alarms[0]["reason"] == "mcp_bridge_unavailable"


def test_no_event_log_ever_attached_does_not_raise():
    """event_log=None for the provider's whole lifetime (several non-TUI call
    sites) must never crash on the buffered path either."""
    mcp_config_missing = "/nonexistent/path/mcp.json"
    DeepSeekProvider(["api.t.com"], mcp_config=mcp_config_missing)
