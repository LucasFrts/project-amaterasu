from types import SimpleNamespace

from amaterasu.agent.deepseek.agent_loop import run_loop
from amaterasu.agent.deepseek.tools import ToolExecutor
from amaterasu.agent.scope_gate import ScopeGate


class _Fn:
    def __init__(self, name, arguments): self.name, self.arguments = name, arguments


class _TC:
    def __init__(self, id, name, arguments): self.id, self.function = id, _Fn(name, arguments)


class _Msg:
    def __init__(self, content=None, tool_calls=None, reasoning_content=None):
        self.content, self.tool_calls, self.reasoning_content = content, tool_calls, reasoning_content


def _executor():
    return ToolExecutor(ScopeGate(["api.t.com"]), shell_exec=lambda c: "HTTP/1.1 200")


def test_loop_runs_tool_then_returns_final_json():
    scripted = [
        _Msg(reasoning_content="think", tool_calls=[
            _TC("c1", "shell", '{"command": "curl https://api.t.com/x"}')]),
        _Msg(content='```json\n{"confirmed": true}\n```'),
    ]
    calls = iter(scripted)
    out = run_loop(lambda msgs: next(calls), _executor(),
                   messages=[{"role": "user", "content": "go"}],
                   max_turns=5, timeout=30)
    assert '"confirmed": true' in out


def test_loop_carries_reasoning_content_after_tool_call():
    msgs = [{"role": "user", "content": "go"}]
    scripted = [
        _Msg(reasoning_content="why", tool_calls=[
            _TC("c1", "shell", '{"command": "curl https://api.t.com/x"}')]),
        _Msg(content='```json\n{}\n```'),
    ]
    calls = iter(scripted)
    run_loop(lambda m: next(calls), _executor(), messages=msgs, max_turns=5, timeout=30)
    # the assistant message object (with reasoning_content) is appended verbatim
    assert any(getattr(m, "reasoning_content", None) == "why" for m in msgs)
    # the tool result was appended after it
    assert any(isinstance(m, dict) and m.get("role") == "tool" for m in msgs)


def test_loop_stops_at_max_turns():
    forever = _Msg(tool_calls=[_TC("c", "shell", '{"command": "curl https://api.t.com/"}')])
    out = run_loop(lambda m: forever, _executor(),
                   messages=[{"role": "user", "content": "go"}],
                   max_turns=3, timeout=30)
    assert out == ""        # never produced a final content block


def test_loop_tolerates_malformed_tool_arguments():
    """Tool arguments that fail json.loads should not crash the loop."""
    scripted = [
        _Msg(tool_calls=[_TC("c1", "shell", "not-json-at-all")]),
        _Msg(content='```json\n{"ok": true}\n```'),
    ]
    calls = iter(scripted)
    out = run_loop(lambda m: next(calls), _executor(),
                   messages=[{"role": "user", "content": "go"}],
                   max_turns=5, timeout=30)
    assert '"ok": true' in out


def test_run_loop_collects_usage_per_turn():
    """usage_sink accumulates per-turn usage objects when provided."""
    # Turn 1: a tool call (usage 10/5); Turn 2: final text (usage 8/4).
    scripted = [
        SimpleNamespace(
            content=None,
            usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5),
            tool_calls=[SimpleNamespace(
                id="t1",
                function=SimpleNamespace(name="shell", arguments='{"command": "curl https://api.t.com/"}'))],
        ),
        SimpleNamespace(
            content="done",
            usage=SimpleNamespace(prompt_tokens=8, completion_tokens=4),
            tool_calls=None,
        ),
    ]
    seq = iter(scripted)
    sink = []
    out = run_loop(lambda m: next(seq), _executor(),
                   messages=[{"role": "user", "content": "x"}],
                   max_turns=5, timeout=600, usage_sink=sink)
    assert out == "done"
    assert [(u.prompt_tokens, u.completion_tokens) for u in sink] == [(10, 5), (8, 4)]


def test_run_loop_usage_sink_none_by_default():
    """When usage_sink is omitted (None), run_loop behaves exactly as before."""
    scripted = [_Msg(content='```json\n{"ok": true}\n```')]
    calls = iter(scripted)
    out = run_loop(lambda m: next(calls), _executor(),
                   messages=[{"role": "user", "content": "go"}],
                   max_turns=5, timeout=30)
    assert '"ok": true' in out
