import pytest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
import json

from amaterasu.agent.deepseek.provider import DeepSeekProvider
from amaterasu.agent.ollama_provider import HybridProvider, OllamaProvider, local_health_check
from amaterasu.agent.config import (LOCAL_DEAD_CONSECUTIVE_CAP, OLLAMA_NUM_CTX,
                                    OLLAMA_NUM_PREDICT)
from amaterasu.agent.telemetry import EventLog


def _unpaired_call_ids(events: list[dict]) -> set:
    """Every llm_call_start's call_id that has no matching llm_call OR
    llm_call_aborted — the dangling-start invariant this suite pins."""
    opened = {e["detail"]["call_id"] for e in events if e["type"] == "llm_call_start"}
    closed = {e["detail"]["call_id"] for e in events
             if e["type"] in ("llm_call", "llm_call_aborted")}
    return opened - closed


class _FakePost:
    """Fake post_fn(url, body) -> dict. Scripts a sequence of native-Ollama
    response dicts, or raises if constructed with raise_exc. Captures every
    (url, body) pair sent to it for assertions."""
    def __init__(self, resps=None, raise_exc=None, captured=None):
        self._resps = iter(resps or [])
        self._raise_exc = raise_exc
        self.captured = captured if captured is not None else []

    def __call__(self, url, body):
        self.captured.append((url, body))
        if self._raise_exc:
            raise self._raise_exc
        return next(self._resps)


def _msg(content=None, tool_calls=None):
    """Build a native-Ollama-shaped response dict for _FakePost to return.
    tool_calls, if given, is a list of (name, arguments_dict) pairs."""
    m = {"content": content}
    if tool_calls:
        m["tool_calls"] = [{"function": {"name": n, "arguments": a}}
                           for n, a in tool_calls]
    return {"message": m, "prompt_eval_count": 10, "eval_count": 5}


class _Msg:
    """Used only for DeepSeekProvider client mocking (OpenAI SDK shape)."""
    def __init__(self, content=None, tool_calls=None):
        self.content, self.tool_calls = content, tool_calls


class _Choice:
    """Used only for DeepSeekProvider client mocking (OpenAI SDK shape)."""
    def __init__(self, msg): self.message = msg


class _Resp:
    """Used only for DeepSeekProvider client mocking (OpenAI SDK shape)."""
    def __init__(self, msg, usage=None):
        self.choices = [_Choice(msg)]
        self.usage = usage


class _FakeOllamaClient:
    """Mimics client.chat.completions.create; scripts a sequence of messages,
    or raises if constructed with raise_exc. Used only for DeepSeekProvider tests."""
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
    ollama_post = _FakePost([_msg(content='```json\n{"ok": true}\n```')])
    ds = _deepseek(client=_FakeOllamaClient([_Msg(content="SHOULD NOT BE CALLED")]))
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       post_fn=ollama_post)
    out = p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert '"ok": true' in out
    assert ollama_post.captured[0][1]["model"] == "qwen3.5:9b"


def test_cheap_model_exception_falls_back_to_deepseek_same_model():
    ollama_post = _FakePost(raise_exc=ConnectionError("refused"))
    ds_client = _FakeOllamaClient([_Msg(content='```json\n{"fallback": true}\n```')])
    ds = _deepseek(client=ds_client)
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       post_fn=ollama_post)
    out = p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert '"fallback": true' in out
    assert ds_client.captured[0]["model"] == "deepseek-v4-flash"


def test_cheap_model_empty_result_falls_back_to_deepseek():
    ollama_post = _FakePost([_msg(content="")])
    ds_client = _FakeOllamaClient([_Msg(content='```json\n{"fallback": true}\n```')])
    ds = _deepseek(client=ds_client)
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       post_fn=ollama_post)
    out = p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert '"fallback": true' in out


def test_non_cheap_model_never_touches_ollama():
    ollama_post = _FakePost([_msg(content="SHOULD NOT BE CALLED")])
    ds_client = _FakeOllamaClient([_Msg(content='```json\n{"pro": true}\n```')])
    ds = _deepseek(client=ds_client)
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       post_fn=ollama_post)
    out = p.complete("cve analyst pass", model="deepseek-v4-pro", max_turns=5,
                     timeout=30)
    assert '"pro": true' in out
    assert ollama_post.captured == []


def test_tool_call_round_trips_through_shared_executor():
    ran = []
    ds = DeepSeekProvider(["api.t.com"],
                          client=_FakeOllamaClient([_Msg(content="unused")]),
                          shell_exec=lambda c: ran.append(c) or "INJECTED")
    ollama_post = _FakePost([
        _msg(tool_calls=[("shell", {"command": "curl https://api.t.com/x"})]),
        _msg(content='```json\n{"ok": true}\n```'),
    ])
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       post_fn=ollama_post)
    out = p.complete("hunt", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert ran == ["curl https://api.t.com/x"]
    assert '"ok": true' in out
    # second call's body must be json.dumps-able even though messages now
    # contains the SimpleNamespace assistant message from turn 1
    import json
    json.dumps(ollama_post.captured[1][1])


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
    ollama_post = _FakePost([_msg(content='```json\n{"ok": true}\n```')])
    ds = _deepseek()
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       post_fn=ollama_post)
    p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    # qwen3.5:9b (local Ollama model) has no entry in LLM_PRICING_PER_1M, so
    # llm_cost_usd correctly returns None (local inference is free).
    assert p.last_cost_usd == ds.last_cost_usd
    assert p.last_thoughts == ds.last_thoughts
    assert p.last_thoughts == []


def test_last_cost_usd_and_thoughts_reflect_deepseek_fallback_call():
    ollama_post = _FakePost(raise_exc=ConnectionError("refused"))
    ds_client = _FakeOllamaClient([_Msg(content='```json\n{"fallback": true}\n```')])
    ds = _deepseek(client=ds_client)
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       post_fn=ollama_post)
    p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert p.last_cost_usd == ds.last_cost_usd
    assert p.last_thoughts == ds.last_thoughts


def test_emit_llm_call_includes_thoughts_detail():
    events = []
    ollama_post = _FakePost([_msg(content='```json\n{"ok": true}\n```')])
    ds = _deepseek()
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       post_fn=ollama_post,
                       event_log=SimpleNamespace(emit=lambda *a, **k: events.append(k),
                                                  _current_host=None, _current_phase=None))
    p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert events, "expected an llm_call event to be emitted"
    # The lambda only captures kwargs, not the positional event type (llm_call_start
    # fires first, closing llm_call second) — find the one carrying "thoughts".
    with_thoughts = [e for e in events if "thoughts" in e["detail"]]
    assert with_thoughts, "expected a llm_call event with thoughts in its detail"


def _events_from(tmp_path) -> list[dict]:
    lines = (tmp_path / "events.jsonl").read_text().splitlines()
    return [json.loads(l) for l in lines]


def test_ollama_served_call_emits_llm_call_start_then_end_with_same_call_id(tmp_path):
    log = EventLog(tmp_path)
    ollama_post = _FakePost([_msg(content='```json\n{"ok": true}\n```')])
    ds = _deepseek()
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       post_fn=ollama_post, event_log=log)
    p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    events = _events_from(tmp_path)
    starts = [e for e in events if e["type"] == "llm_call_start"]
    ends = [e for e in events if e["type"] == "llm_call"]
    assert len(starts) == len(ends) == 1
    assert starts[0]["detail"]["call_id"] == ends[0]["detail"]["call_id"]
    assert not _unpaired_call_ids(events)


def test_hybrid_local_failure_leaves_no_dangling_call_id_on_exception(tmp_path):
    """The local tier raises; DeepSeek serves the call and the overall
    complete() call succeeds — but the ABANDONED local attempt's
    llm_call_start must not be left stranded forever. Pins the exact defect
    this task's review caught: a logical call that succeeds overall must
    still leave every llm_call_start matched by exactly one llm_call
    (served) or llm_call_aborted (abandoned) — never neither."""
    log = EventLog(tmp_path)
    ollama_post = _FakePost(raise_exc=ConnectionError("refused"))
    ds_client = _FakeOllamaClient([_Msg(content='```json\n{"fallback": true}\n```')])
    ds = _deepseek(client=ds_client)
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       post_fn=ollama_post)
    # Set via the property (not the constructor kwarg) — mirrors how
    # orchestrator.py actually wires this (`provider.event_log = elog` after
    # construction), which is what propagates the log onto the wrapped
    # DeepSeekProvider too (the constructor's own event_log= param does not).
    p.event_log = log
    out = p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert '"fallback": true' in out    # the overall call DID succeed
    events = _events_from(tmp_path)
    starts = [e for e in events if e["type"] == "llm_call_start"]
    ends = [e for e in events if e["type"] == "llm_call"]
    aborted = [e for e in events if e["type"] == "llm_call_aborted"]
    # Exactly two attempts were opened (local, then DeepSeek); exactly one
    # was served and exactly one was abandoned.
    assert len(starts) == 2
    assert len(ends) == 1
    assert len(aborted) == 1
    assert aborted[0]["detail"]["tier"] == "ollama"
    assert aborted[0]["detail"]["reason"] == "exception"
    # The invariant: no start without a matching close of either kind.
    assert not _unpaired_call_ids(events)


def test_hybrid_local_failure_leaves_no_dangling_call_id_on_empty_result(tmp_path):
    """Same shape, but the local tier returns an empty/whitespace result
    instead of raising — _complete_ollama's own close already ran for that
    call_id before HybridProvider ever sees it, so no abort is needed (and
    none must be emitted): still zero unpaired ids either way."""
    log = EventLog(tmp_path)
    ollama_post = _FakePost([_msg(content="   ")])   # empty/whitespace, no raise
    ds_client = _FakeOllamaClient([_Msg(content='```json\n{"fallback": true}\n```')])
    ds = _deepseek(client=ds_client)
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       post_fn=ollama_post)
    p.event_log = log   # see comment in the sibling exception-path test above
    p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    events = _events_from(tmp_path)
    starts = [e for e in events if e["type"] == "llm_call_start"]
    ends = [e for e in events if e["type"] == "llm_call"]
    aborted = [e for e in events if e["type"] == "llm_call_aborted"]
    assert len(starts) == 2
    assert len(ends) == 2          # the local attempt closed itself; no abort needed
    assert len(aborted) == 0
    assert not _unpaired_call_ids(events)


def test_concurrent_hybrid_calls_leave_no_cross_thread_mispairing(tmp_path, monkeypatch):
    """The shape HUNT_WAVE_WIDTH>1 actually produces: several hunt agents
    sharing ONE provider instance and ONE EventLog, dispatched through a
    ThreadPoolExecutor, each with a failing local tier falling back to
    DeepSeek. This is exactly the race a shared "last open call_id" pointer
    would get wrong (one thread's abort retiring a DIFFERENT thread's still
    in-flight call_id — a mispaired close, which looks correct and is worse
    than a dangling one). Every call_id generated locally and closed only
    from its own stack frame can't do that: assert the invariant holds
    across every concurrent call — no unpaired call_id, AND no call_id
    closed by more than one event."""
    # Keep every call actually attempting the local tier (not just the first
    # LOCAL_DEAD_CONSECUTIVE_CAP of them before the breaker trips and later
    # calls skip straight to "latched_off") so the race this test targets —
    # concurrent threads each aborting their OWN ollama attempt — is actually
    # exercised n times, not incidentally short-circuited.
    monkeypatch.setattr("amaterasu.agent.ollama_provider.LOCAL_DEAD_CONSECUTIVE_CAP", 10_000)
    log = EventLog(tmp_path)
    ollama_post = _FakePost(raise_exc=ConnectionError("refused"))   # every attempt fails
    n = 12
    ds_client = _FakeOllamaClient(
        [_Msg(content='```json\n{"fallback": true}\n```')] * (n + 4))
    ds = _deepseek(client=ds_client)
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       post_fn=ollama_post)
    p.event_log = log

    def _call(i):
        return p.complete(f"hunt it #{i}", model="deepseek-v4-flash",
                          max_turns=5, timeout=30)

    with ThreadPoolExecutor(max_workers=n) as ex:
        results = list(ex.map(_call, range(n)))
    assert all('"fallback": true' in r for r in results)

    events = _events_from(tmp_path)
    starts = [e for e in events if e["type"] == "llm_call_start"]
    ends = [e for e in events if e["type"] == "llm_call"]
    aborted = [e for e in events if e["type"] == "llm_call_aborted"]
    # 2 attempts per call (ollama fails, deepseek serves): n ollama aborts,
    # n deepseek closes.
    assert len(starts) == 2 * n
    assert len(ends) == n
    assert len(aborted) == n
    # The real invariant: every call_id opened exactly once is closed by
    # exactly one event (never zero — dangling; never more than one —
    # mispaired/double-closed), and no close event's call_id is shared by
    # two different start events.
    assert not _unpaired_call_ids(events)
    start_ids = [e["detail"]["call_id"] for e in starts]
    close_ids = [e["detail"]["call_id"] for e in ends + aborted]
    assert len(start_ids) == len(set(start_ids)), "a call_id was opened twice"
    assert len(close_ids) == len(set(close_ids)), "a call_id was closed twice"
    assert set(start_ids) == set(close_ids)


def test_request_body_sends_think_false_and_num_ctx_predict():
    ollama_post = _FakePost([_msg(content='```json\n{"ok": true}\n```')])
    ds = _deepseek()
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       post_fn=ollama_post)
    p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    body = ollama_post.captured[0][1]
    assert body["think"] is False
    assert body["options"] == {"num_ctx": OLLAMA_NUM_CTX, "num_predict": OLLAMA_NUM_PREDICT}


def test_chat_url_strips_trailing_v1_and_appends_api_chat():
    ollama_post = _FakePost([_msg(content='```json\n{"ok": true}\n```')])
    ds = _deepseek()
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       post_fn=ollama_post)
    p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert ollama_post.captured[0][0] == "http://x:11434/api/chat"


def test_ollama_provider_cheap_model_routes_to_ollama():
    ollama_post = _FakePost([_msg(content='```json\n{"ok": true}\n```')])
    ds = _deepseek()
    p = OllamaProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       post_fn=ollama_post)
    out = p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert '"ok": true' in out
    assert ollama_post.captured[0][1]["model"] == "qwen3.5:9b"


def test_ollama_provider_mid_model_still_routes_to_ollama():
    # The key behavioral delta vs HybridProvider: no tier check, so even a
    # MID-tier model id (deepseek-v4-pro) still goes to Ollama, never DeepSeek.
    ollama_post = _FakePost([_msg(content='```json\n{"pro-on-ollama": true}\n```')])
    ds_client = _FakeOllamaClient([_Msg(content="SHOULD NOT BE CALLED")])
    ds = _deepseek(client=ds_client)
    p = OllamaProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       post_fn=ollama_post)
    out = p.complete("cve analyst pass", model="deepseek-v4-pro", max_turns=5,
                     timeout=30)
    assert '"pro-on-ollama": true' in out
    assert ds_client.captured == []


def test_ollama_provider_exception_propagates():
    ollama_post = _FakePost(raise_exc=ConnectionError("refused"))
    ds_client = _FakeOllamaClient([_Msg(content="SHOULD NOT BE CALLED")])
    ds = _deepseek(client=ds_client)
    p = OllamaProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       post_fn=ollama_post)
    with pytest.raises(ConnectionError, match="refused"):
        p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert ds_client.captured == []


def test_ollama_provider_empty_result_returned_as_is():
    ollama_post = _FakePost([_msg(content="")])
    ds_client = _FakeOllamaClient([_Msg(content="SHOULD NOT BE CALLED")])
    ds = _deepseek(client=ds_client)
    p = OllamaProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       post_fn=ollama_post)
    out = p.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert out == ""
    assert ds_client.captured == []


def test_ollama_provider_tool_call_round_trips_through_shared_executor():
    ran = []
    ds = DeepSeekProvider(["api.t.com"],
                          client=_FakeOllamaClient([_Msg(content="unused")]),
                          shell_exec=lambda c: ran.append(c) or "INJECTED")
    ollama_post = _FakePost([
        _msg(tool_calls=[("shell", {"command": "curl https://api.t.com/x"})]),
        _msg(content='```json\n{"ok": true}\n```'),
    ])
    p = OllamaProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       post_fn=ollama_post)
    out = p.complete("hunt", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert ran == ["curl https://api.t.com/x"]
    assert '"ok": true' in out


def test_ollama_provider_stops_early_on_ctx_budget_and_harvests():
    """Ollama's real ceiling truncates a turn's prompt SILENTLY (no error) once
    it crosses num_ctx - num_predict. Once one turn's own prompt_eval_count is
    already within OLLAMA_CTX_SAFETY_MARGIN of that ceiling, the loop must stop
    issuing further turns and harvest instead of risking a truncated request
    on the next (bigger) turn — even with a full 40-turn hunt budget."""
    at_ceiling = OLLAMA_NUM_CTX - OLLAMA_NUM_PREDICT

    def _tool_msg(prompt_eval_count):
        return {"message": {"content": "", "tool_calls": [
                    {"function": {"name": "shell",
                                 "arguments": {"command": "curl https://api.t.com/x"}}}]},
                "prompt_eval_count": prompt_eval_count, "eval_count": 5}

    ollama_post = _FakePost([
        _tool_msg(1000),                                 # turn 1: nowhere near the ceiling
        _tool_msg(at_ceiling),                            # turn 2: crosses the safety margin
        {"message": {"content": '```json\n{"harvested": true}\n```'},
         "prompt_eval_count": 5, "eval_count": 5},         # forced harvest call (tools=[])
    ])
    ds = DeepSeekProvider(["api.t.com"],
                          client=_FakeOllamaClient([_Msg(content="unused")]),
                          shell_exec=lambda c: "INJECTED")
    p = OllamaProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       post_fn=ollama_post)
    out = p.complete("hunt", model="deepseek-v4-flash", max_turns=40, timeout=600)
    assert '"harvested": true' in out
    assert len(ollama_post.captured) == 3   # 2 tool turns + 1 harvest, NOT 40


def test_ollama_provider_close_and_last_cost_usd_delegate_to_wrapped_deepseek():
    calls = []
    ds = _deepseek()
    ds.close = lambda: calls.append("closed")
    p = OllamaProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b")
    p.close()
    assert calls == ["closed"]

    ollama_post = _FakePost([_msg(content='```json\n{"ok": true}\n```')])
    ds2 = _deepseek()
    p2 = OllamaProvider(ds2, base_url="http://x:11434/v1", model="qwen3.5:9b",
                        post_fn=ollama_post)
    p2.complete("hunt it", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert p2.last_cost_usd == ds2.last_cost_usd
    assert p2.last_thoughts == ds2.last_thoughts


from amaterasu.agent.ollama_provider import _adapt_message, _serialize_messages
from amaterasu.agent.config import OLLAMA_NUM_CTX, OLLAMA_NUM_PREDICT


def test_adapt_message_native_tool_call_shape():
    resp = {
        "message": {
            "content": "",
            "tool_calls": [
                {"function": {"name": "shell", "arguments": {"command": "id"}}},
            ],
        },
        "prompt_eval_count": 120,
        "eval_count": 40,
    }
    msg = _adapt_message(resp)
    assert msg.content == ""
    assert msg.tool_calls[0].id == "call_0"
    assert msg.tool_calls[0].function.name == "shell"
    import json
    assert json.loads(msg.tool_calls[0].function.arguments) == {"command": "id"}
    assert msg.usage.prompt_tokens == 120
    assert msg.usage.completion_tokens == 40


def test_adapt_message_empty_tool_calls_list_becomes_none():
    resp = {"message": {"content": "done", "tool_calls": []}}
    msg = _adapt_message(resp)
    assert msg.tool_calls is None
    assert msg.content == "done"


def test_adapt_message_missing_fields_default_safely():
    msg = _adapt_message({})
    assert msg.content == ""
    assert msg.tool_calls is None
    assert msg.usage.prompt_tokens == 0
    assert msg.usage.completion_tokens == 0


def test_serialize_messages_converts_prior_assistant_namespace_back_to_dict():
    from types import SimpleNamespace
    import json
    prior_assistant = _adapt_message({
        "message": {"content": "", "tool_calls": [
            {"function": {"name": "shell", "arguments": {"command": "id"}}},
        ]},
    })
    messages = [
        {"role": "user", "content": "hunt it"},
        prior_assistant,
        {"role": "tool", "tool_call_id": "call_0", "content": "uid=0"},
    ]
    out = _serialize_messages(messages)
    # every entry must be a plain dict (json.dumps-able) ...
    json.dumps(out)
    assert out[0] == {"role": "user", "content": "hunt it"}
    assert out[1]["role"] == "assistant"
    assert out[1]["content"] == ""
    assert out[1]["tool_calls"][0]["function"]["name"] == "shell"
    assert out[1]["tool_calls"][0]["function"]["arguments"] == {"command": "id"}
    assert out[2] == {"role": "tool", "tool_call_id": "call_0", "content": "uid=0"}


def test_health_check_ok_when_model_answers():
    post = _FakePost([_msg(content="PONG")])
    r = local_health_check(base_url="http://x:11434/v1", model="qwen3.5:2b", post_fn=post)
    assert r["ok"] is True and r["served"] == "ollama" and r["error"] is None


def test_health_check_reports_500_not_raises():
    post = _FakePost(raise_exc=RuntimeError("HTTPError 500: out of memory"))
    r = local_health_check(base_url="http://x:11434/v1", model="qwen3.5:2b", post_fn=post)
    assert r["ok"] is False and r["served"] is None and "out of memory" in r["error"]


class _Elog:
    def __init__(self):
        self.events = []
        self._current_host = None
        self._current_phase = None

    def emit(self, type, *, host=None, phase=None, detail=None, parent=None,
             agent_id=None):
        self.events.append({"type": type, "detail": detail or {}})
        return "e0"

    def subsystem(self, name, *, host=None, phase=None, **counters):
        self.emit("subsystem", detail={"name": name, **counters})


def _subsystems(elog):
    return [e["detail"] for e in elog.events if e["type"] == "subsystem"]


class _FakeDelegate:
    """Minimal LLMProvider-shaped fake for a fallback delegate (deepseek or
    haiku) — records every complete() call and returns a canned, labeled
    string so a test can tell which delegate actually served a given call."""
    def __init__(self, label):
        self.label = label
        self.calls = []

    def complete(self, prompt, *, model, max_turns=40, timeout=600,
                tools_on=False, thinking=None):
        self.calls.append({"prompt": prompt, "model": model})
        return f'```json\n{{"served_by": "{self.label}"}}\n```'


def _trip_breaker(p, *, n=3):
    """Drive n consecutive local-dead cheap-tier calls so the breaker latches
    (matches LOCAL_DEAD_CONSECUTIVE_CAP == 3) before the test's own assertions."""
    for _ in range(n):
        p.complete("warm up", model="deepseek-v4-flash", max_turns=5, timeout=30)


def test_hybrid_provider_alternates_fallback_after_breaker_trips():
    """Operator decision (2026-10-21 qwen-active-exploration-bots design):
    once the breaker has latched, successive MODEL_CHEAP calls alternate
    between a deepseek-flash-backed delegate and a claude-haiku-backed
    delegate, instead of always re-hitting the same DeepSeek delegate."""
    elog = _Elog()
    ollama_post = _FakePost(raise_exc=ConnectionError("refused"))
    ds_client = _FakeOllamaClient([_Msg(content='```json\n{"ignored": true}\n```')] * 10)
    ds = _deepseek(client=ds_client)
    haiku = _FakeDelegate("haiku")
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       post_fn=ollama_post, event_log=elog,
                       alternate_fallback=True, haiku_delegate=haiku)
    _trip_breaker(p)   # 3 consecutive failures -> breaker latched
    assert p._local_dead_streak >= LOCAL_DEAD_CONSECUTIVE_CAP

    p.complete("post-latch call A", model="deepseek-v4-flash", max_turns=5, timeout=30)
    p.complete("post-latch call B", model="deepseek-v4-flash", max_turns=5, timeout=30)

    served = [s["served"] for s in _subsystems(elog) if s["name"] == "provider_hybrid"]
    post_latch_served = served[3:5]   # the two calls made AFTER _trip_breaker
    assert len(post_latch_served) == 2
    assert post_latch_served[0] != post_latch_served[1], (
        "the two post-latch calls must NOT both resolve to the same fallback delegate")
    assert set(post_latch_served) == {"deepseek", "haiku"}
    assert len(haiku.calls) == 1


def test_hybrid_provider_default_fallback_unaffected_by_breaker_latch():
    """Non-opted-in callers (every existing HybridProvider construction site)
    must see byte-identical behavior to before this change: every fallback,
    latched or not, always resolves to the single wrapped DeepSeekProvider."""
    elog = _Elog()
    ollama_post = _FakePost(raise_exc=ConnectionError("refused"))
    ds_client = _FakeOllamaClient(
        [_Msg(content='```json\n{"fallback": true}\n```')] * 10)
    ds = _deepseek(client=ds_client)
    p = HybridProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:9b",
                       post_fn=ollama_post, event_log=elog)   # no alternate_fallback kwarg
    _trip_breaker(p)
    assert p._local_dead_streak >= LOCAL_DEAD_CONSECUTIVE_CAP

    out_a = p.complete("post-latch call A", model="deepseek-v4-flash", max_turns=5, timeout=30)
    out_b = p.complete("post-latch call B", model="deepseek-v4-flash", max_turns=5, timeout=30)
    assert '"fallback": true' in out_a
    assert '"fallback": true' in out_b

    served = [s["served"] for s in _subsystems(elog) if s["name"] == "provider_hybrid"]
    assert served == ["deepseek"] * 5


def test_ollama_logs_single_model_once_when_phase_model_differs():
    elog = _Elog()
    post = _FakePost([_msg(content="A"), _msg(content="B")])
    ds = _deepseek()
    p = OllamaProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:2b",
                       post_fn=post, event_log=elog)
    p.complete("t", model="deepseek-v4-pro", max_turns=5, timeout=30)
    p.complete("t", model="deepseek-v4-flash", max_turns=5, timeout=30)
    singles = [s for s in _subsystems(elog) if s["name"] == "provider_local_singlemodel"]
    assert len(singles) == 1 and singles[0]["served"] == "qwen3.5:2b"
