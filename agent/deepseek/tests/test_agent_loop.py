import json
import time
from types import SimpleNamespace

from amaterasu.agent.deepseek.agent_loop import run_loop
from amaterasu.agent.deepseek.tools import ToolExecutor
from amaterasu.agent.scope_gate import ScopeGate


class _Fn:
    def __init__(self, name, arguments): self.name, self.arguments = name, arguments


class _TC:
    def __init__(self, id, name, arguments): self.id, self.function = id, _Fn(name, arguments)


class _Msg:
    def __init__(self, content=None, tool_calls=None, reasoning_content=None, usage=None):
        self.content, self.tool_calls, self.reasoning_content = content, tool_calls, reasoning_content
        self.usage = usage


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
    assert out == ""        # never produced a final content block (no harvest_fn)


def test_loop_stops_early_on_token_budget_and_harvests():
    """A provider whose backend truncates silently past its context window (Ollama)
    needs the loop to stop BEFORE issuing a turn that would overflow it, rather
    than discover the truncation after the fact. Once a turn's own reported
    prompt_tokens crosses token_budget, the next turn is skipped in favor of the
    harvest path — well before max_turns is reached."""
    from types import SimpleNamespace
    forever = _Msg(tool_calls=[_TC("c", "shell", '{"command": "curl https://api.t.com/"}')],
                   usage=SimpleNamespace(prompt_tokens=50_000, completion_tokens=5))
    harvest = _Msg(content='```json\n[]\n```')
    calls = []
    out = run_loop(lambda m: (calls.append(1), forever)[1], _executor(),
                   messages=[{"role": "user", "content": "go"}],
                   max_turns=40, timeout=600, token_budget=10_000,
                   harvest_fn=lambda m: harvest)
    assert out == '```json\n[]\n```'
    assert len(calls) == 1        # stopped after the FIRST over-budget turn, not 40


def test_loop_stays_under_budget_keeps_running():
    """A turn whose prompt_tokens stays under token_budget must not trigger an
    early stop — the guard only fires once the ceiling is actually approached."""
    small = _Msg(content='```json\n{"fine": true}\n```',
                 usage=SimpleNamespace(prompt_tokens=100, completion_tokens=5))
    out = run_loop(lambda m: small, _executor(),
                   messages=[{"role": "user", "content": "go"}],
                   max_turns=5, timeout=30, token_budget=10_000)
    assert '"fine": true' in out


def test_loop_harvests_on_exhaustion_when_harvest_fn_given():
    """A hunter that tool-calls until the turn cap used to be discarded (returns "").
    With a harvest_fn, one final tools-off call turns its observations into a
    structured finding instead of throwing the whole session away."""
    forever = _Msg(tool_calls=[_TC("c", "shell", '{"command": "curl https://api.t.com/"}')])
    harvest = _Msg(content='```json\n[{"vuln_class": "sqli", "url": "https://api.t.com/login"}]\n```')
    msgs = [{"role": "user", "content": "go"}]
    used = []
    out = run_loop(lambda m: forever, _executor(), messages=msgs,
                   max_turns=3, timeout=30,
                   harvest_fn=lambda m: (used.append(1), harvest)[1],
                   usage_sink=None)
    assert '"sqli"' in out                       # harvested, not discarded
    assert used == [1]                           # harvest_fn was called exactly once
    # the harvest instruction was appended to the transcript before the final call
    assert any(isinstance(m, dict) and m.get("role") == "user"
               and "budget" in str(m.get("content", "")).lower() for m in msgs)


def test_loop_harvest_records_thoughts():
    """The harvest call is a real LLM call — its output must reach thoughts_sink so
    telemetry (and the cost/num_turns accounting) stays honest."""
    forever = _Msg(tool_calls=[_TC("c", "shell", '{"command": "curl https://api.t.com/"}')])
    harvest = _Msg(content='```json\n[]\n```')
    thoughts = []
    run_loop(lambda m: forever, _executor(), messages=[{"role": "user", "content": "go"}],
             max_turns=2, timeout=30, harvest_fn=lambda m: harvest, thoughts_sink=thoughts)
    assert thoughts and "harvest" in json.dumps(thoughts[-1]).lower()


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


def test_run_loop_collects_thoughts_per_turn():
    """thoughts_sink accumulates one entry per tool-calling turn, with capped fields."""
    scripted = [
        _Msg(content="I should check the login form",
             reasoning_content="the fingerprint shows a login form, testing it first",
             tool_calls=[_TC("c1", "shell", '{"command": "curl https://api.t.com/login"}')]),
        _Msg(content='```json\n{"ok": true}\n```'),
    ]
    calls = iter(scripted)
    sink = []
    out = run_loop(lambda m: next(calls), _executor(),
                   messages=[{"role": "user", "content": "go"}],
                   max_turns=5, timeout=30, thoughts_sink=sink)
    assert '"ok": true' in out
    assert len(sink) == 1
    assert sink[0]["text"] == "I should check the login form"
    assert sink[0]["reasoning"] == "the fingerprint shows a login form, testing it first"
    assert sink[0]["tool_calls"] == [
        {"name": "shell", "args": '{"command": "curl https://api.t.com/login"}'}]


def test_run_loop_caps_thought_field_lengths():
    """Each field is truncated to its cap even when the model returns more."""
    long_text = "x" * 1000
    long_reasoning = "y" * 3000
    long_args = json.dumps({"command": "z" * 500})
    scripted = [
        _Msg(content=long_text, reasoning_content=long_reasoning,
             tool_calls=[_TC("c1", "shell", long_args)]),
        _Msg(content='```json\n{}\n```'),
    ]
    calls = iter(scripted)
    sink = []
    run_loop(lambda m: next(calls), _executor(),
             messages=[{"role": "user", "content": "go"}],
             max_turns=5, timeout=30, thoughts_sink=sink)
    assert len(sink[0]["text"]) == 400
    assert len(sink[0]["reasoning"]) == 1500
    assert len(sink[0]["tool_calls"][0]["args"]) == 200


def test_run_loop_thoughts_sink_none_by_default():
    """When thoughts_sink is omitted, run_loop behaves exactly as before."""
    scripted = [_Msg(content='```json\n{"ok": true}\n```')]
    calls = iter(scripted)
    out = run_loop(lambda m: next(calls), _executor(),
                   messages=[{"role": "user", "content": "go"}],
                   max_turns=5, timeout=30)
    assert '"ok": true' in out


def test_run_loop_deadline_breaks_unterminating_tool_chain():
    """The wall-clock deadline must stop an infinite tool-calling loop early.

    This test discriminates a working deadline from a broken one:
    - Without the deadline check, the loop would run all max_turns (~4+ seconds).
    - With the deadline check (0.1s), it must break far earlier (~few turns).
    Asserts calls["n"] << max_turns to fail if deadline is removed.
    """
    calls = {"n": 0}

    def create_fn(messages):
        calls["n"] += 1
        return _Msg(tool_calls=[_TC("c", "shell", '{"command": "curl https://api.t.com/"}')])

    class _SlowExec:
        def execute(self, name, args):
            time.sleep(0.02)
            return "ok"
        def schemas(self):
            return []

    t0 = time.monotonic()
    run_loop(create_fn, _SlowExec(),
             messages=[{"role": "user", "content": "go"}],
             max_turns=200, timeout=0.1)
    elapsed = time.monotonic() - t0

    # Deadline (0.1s) must stop the loop far before max_turns=200.
    # Without the deadline check, the loop would run all 200 turns (~4s+).
    assert calls["n"] < 50, f"deadline did not bound the loop: {calls['n']} turns"
    assert elapsed < 2.0


class _SlowExecutor:
    """Executor double: call number `slow_at` sleeps past the wall budget."""
    def __init__(self, slow_at=None, sleep_s=0.1):
        self.n, self.slow_at, self.sleep_s = 0, slow_at, sleep_s
    def execute(self, name, args):
        self.n += 1
        if self.n == self.slow_at:
            time.sleep(self.sleep_s)
        return "ok"


def test_wall_clock_checked_between_tool_calls_not_just_per_turn():
    """One slow tool call must reach the harvest path without issuing another model turn."""
    turns = {"n": 0}
    def create(m):
        turns["n"] += 1
        return _Msg(tool_calls=[_TC("c", "shell", '{"command": "curl https://api.t.com/"}')])
    harvested = []
    out = run_loop(create, _SlowExecutor(slow_at=1, sleep_s=0.1), messages=[{"role": "user", "content": "go"}],
                   max_turns=50, timeout=0.02,
                   harvest_fn=lambda m: (harvested.append(1), _Msg(content="[]"))[1])
    assert turns["n"] == 1                       # no second model turn after the breach
    assert harvested == [1]                      # went straight to the harvest path
    assert out == "[]"


def test_multiple_tool_calls_in_one_turn_still_bounded():
    """A 3-call batch whose 2nd call breaches the budget must not run the 3rd call."""
    ex = _SlowExecutor(slow_at=2, sleep_s=0.1)
    tool_calls = [_TC(f"c{i}", "shell", '{"command": "curl https://api.t.com/"}') for i in range(3)]
    run_loop(lambda m: _Msg(tool_calls=tool_calls), ex,
             messages=[{"role": "user", "content": "go"}], max_turns=5, timeout=0.05)
    assert ex.n == 2
