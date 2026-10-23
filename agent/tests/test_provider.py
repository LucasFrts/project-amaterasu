import json
import subprocess
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from amaterasu.agent import provider as prov
from amaterasu.agent.provider import ClaudeCodeProvider, FakeProvider
from amaterasu.agent.telemetry import EventLog


def test_fake_provider_returns_canned_and_records_calls():
    p = FakeProvider(["resp-1", "resp-2"])
    assert p.complete("prompt-a", model="m", max_turns=1, timeout=1, tools_on=False) == "resp-1"
    assert p.complete("prompt-b", model="m", max_turns=1, timeout=1, tools_on=False) == "resp-2"
    assert p.calls == ["prompt-a", "prompt-b"]


def test_fake_provider_default_when_exhausted():
    p = FakeProvider([])
    out = p.complete("x", model="m", max_turns=1, timeout=1, tools_on=False)
    assert "```json" in out                       # safe empty json default


def test_fake_provider_emits_llm_call_start_then_end_with_same_call_id(tmp_path):
    """--mock's telemetry shape must match production: a mock whose shape
    differs can't verify the cockpit it exists to verify offline."""
    log = EventLog(tmp_path)
    p = FakeProvider(["resp-1"])
    p.event_log = log
    p.complete("x", model="m", max_turns=1, timeout=1, tools_on=False)
    lines = (tmp_path / "events.jsonl").read_text().splitlines()
    recs = [json.loads(l) for l in lines]
    starts = [r for r in recs if r["type"] == "llm_call_start"]
    ends = [r for r in recs if r["type"] == "llm_call"]
    assert len(starts) == len(ends) == 1
    assert starts[0]["detail"]["call_id"] == ends[0]["detail"]["call_id"]


def test_llm_call_start_and_end_carry_the_dispatched_agent_id_and_parent(tmp_path):
    """I1: emit_llm_call_start/_emit_llm_call used to stamp only host/phase
    -- no agent_id ever reached an llm_call* event, so the TUI roster's
    thinking glyph could never appear for an agent entity. Set via
    note_position (an attribute beside _current_host, same convention),
    the way orchestrator.py's per-lead wave worker sets it at dispatch."""
    log = EventLog(tmp_path)
    log.note_position(host="api.t.com", agent_id="hunt:api.t.com:1", parent="d1")
    p = FakeProvider(["resp-1"])
    p.event_log = log
    p.complete("x", model="m", max_turns=1, timeout=1, tools_on=False)
    recs = [json.loads(l) for l in (tmp_path / "events.jsonl").read_text().splitlines()]
    starts = [r for r in recs if r["type"] == "llm_call_start"]
    ends = [r for r in recs if r["type"] == "llm_call"]
    assert starts[0]["agent_id"] == "hunt:api.t.com:1"
    assert starts[0]["parent"] == "d1"
    assert ends[0]["agent_id"] == "hunt:api.t.com:1"
    assert ends[0]["parent"] == "d1"


def test_claude_provider_builds_argv_and_parses_result(monkeypatch):
    captured = {}

    class _CP:
        def __init__(self, rc, out):
            self.returncode, self.stdout, self.stderr = rc, out, ""

    def fake_run(cmd, capture_output, text, timeout, **kwargs):
        captured["cmd"] = cmd
        import json
        return _CP(0, json.dumps({"result": "AGENT OUTPUT", "num_turns": 3}))

    monkeypatch.setattr(prov.subprocess, "run", fake_run)
    out = ClaudeCodeProvider().complete("do it", model="claude-sonnet-4-6",
                                        max_turns=5, timeout=30, tools_on=False)
    assert out == "AGENT OUTPUT"
    assert captured["cmd"][0] == "claude" and "-p" in captured["cmd"]
    assert "--model" in captured["cmd"] and "claude-sonnet-4-6" in captured["cmd"]
    assert "--disable-slash-commands" in captured["cmd"]   # tools_on False


def test_claude_provider_timeout_returns_empty(monkeypatch):
    def boom(*a, **k):
        raise prov.subprocess.TimeoutExpired(cmd="claude", timeout=1)
    monkeypatch.setattr(prov.subprocess, "run", boom)
    assert ClaudeCodeProvider().complete("x", model="m", max_turns=1, timeout=1, tools_on=False) == ""


def test_claude_provider_missing_binary_closes_llm_call_start(monkeypatch, tmp_path):
    """A missing/unexecutable `claude` binary raises OSError
    (FileNotFoundError), not TimeoutExpired -- the old except clause only
    caught the timeout case, leaving llm_call_start open forever.

    The call_id is closed AND the error RE-RAISED (same shape as the sibling
    deepseek `except Exception`): swallowing it into ("", None) would make a
    misconfigured legacy run look like a model that answered with nothing, in
    every phase."""
    def boom(*a, **k):
        raise FileNotFoundError("claude: command not found")
    monkeypatch.setattr(prov.subprocess, "run", boom)

    log = EventLog(tmp_path)
    p = ClaudeCodeProvider()
    p.event_log = log
    with pytest.raises(FileNotFoundError):
        p.complete("x", model="m", max_turns=1, timeout=1, tools_on=False)

    lines = (tmp_path / "events.jsonl").read_text().splitlines()
    recs = [json.loads(l) for l in lines]
    starts = [r for r in recs if r["type"] == "llm_call_start"]
    aborted = [r for r in recs if r["type"] == "llm_call_aborted"]
    assert len(starts) == len(aborted) == 1
    assert starts[0]["detail"]["call_id"] == aborted[0]["detail"]["call_id"]


class _CP:
    def __init__(self, rc, out):
        self.returncode, self.stdout, self.stderr = rc, out, ""


def _run_returning(out):
    def fake_run(cmd, capture_output, text, timeout, **kwargs):
        return _CP(0, out)
    return fake_run


def test_is_limit_text_detects_usage_notices():
    assert prov._is_limit_text("You've hit your session limit · resets 1:10pm")
    assert prov._is_limit_text("Claude usage limit reached")
    assert not prov._is_limit_text("legit agent finding with a session cookie")
    assert not prov._is_limit_text("")


def test_claude_provider_collapses_is_error_to_empty(monkeypatch):
    import json
    monkeypatch.setattr(prov.subprocess, "run",
                        _run_returning(json.dumps({"is_error": True, "result": "boom"})))
    assert ClaudeCodeProvider().complete("x", model="m", max_turns=1, timeout=1, tools_on=False) == ""


def test_claude_provider_collapses_limit_result_to_empty(monkeypatch):
    import json
    monkeypatch.setattr(prov.subprocess, "run",
                        _run_returning(json.dumps({"result": "You've hit your session limit · resets 1pm"})))
    assert ClaudeCodeProvider().complete("x", model="m", max_turns=1, timeout=1, tools_on=False) == ""


def test_claude_provider_non_json_limit_returns_empty(monkeypatch):
    monkeypatch.setattr(prov.subprocess, "run",
                        _run_returning("You've hit your session limit · resets 1:10pm"))
    assert ClaudeCodeProvider().complete("x", model="m", max_turns=1, timeout=1, tools_on=False) == ""


def test_fakeprovider_records_models():
    p = FakeProvider(["a", "b"])
    p.complete("p1", model="m1", max_turns=1, timeout=1)
    p.complete("p2", model="m2", max_turns=1, timeout=1)
    assert p.models == ["m1", "m2"]
    assert len(p.calls) == 2


def test_limit_hit_emits_event(tmp_path):
    log = EventLog(tmp_path)
    provider = ClaudeCodeProvider(event_log=log)

    fake_result = subprocess.CompletedProcess(
        args=[], returncode=0,
        stdout=json.dumps({"result": "usage limit reached, resets at 5pm"}),
        stderr="")
    with patch("subprocess.run", return_value=fake_result):
        out = provider.complete("hunt this", model="claude-sonnet-4-6")

    assert out == ""
    lines = (tmp_path / "events.jsonl").read_text().splitlines()
    recs = [json.loads(l) for l in lines]
    # llm_call_start opens before the request; limit_hit is the diagnostic
    # marker; llm_call_aborted closes THIS call's own call_id (never a bare
    # dangling start, and never a normal llm_call close since it never
    # reached _emit_llm_call).
    assert [r["type"] for r in recs] == ["llm_call_start", "limit_hit", "llm_call_aborted"]
    assert "usage limit" in recs[1]["detail"]["marker"]
    assert recs[0]["detail"]["call_id"] == recs[2]["detail"]["call_id"]
    assert recs[2]["detail"]["reason"] == "limit"


class _RecLog:
    def __init__(self):
        self.events = []
        self._current_phase = "hunt"
        self._current_host = "api.x"

    def emit(self, type, *, host=None, phase=None, detail=None, parent=None,
             agent_id=None):
        self.events.append({"type": type, "host": host, "phase": phase, "detail": detail or {}})
        return f"e{len(self.events)-1}"


def test_llm_call_emits_start_then_end_with_same_call_id(monkeypatch):
    log = _RecLog()
    prov_inst = ClaudeCodeProvider(event_log=log)
    fake_stdout = json.dumps({"is_error": False, "result": "ok", "num_turns": 1})
    monkeypatch.setattr("amaterasu.agent.provider.subprocess.run",
                        lambda *a, **k: SimpleNamespace(stdout=fake_stdout, stderr="", returncode=0))
    prov_inst.complete("x", model="m")
    starts = [e for e in log.events if e["type"] == "llm_call_start"]
    ends = [e for e in log.events if e["type"] == "llm_call"]
    assert len(starts) == len(ends) == 1
    assert starts[0]["detail"]["call_id"] == ends[0]["detail"]["call_id"]


def test_llm_call_start_emitted_even_when_call_raises(monkeypatch):
    log = _RecLog()
    prov_inst = ClaudeCodeProvider(event_log=log)

    def boom(*a, **k):
        raise prov.subprocess.TimeoutExpired(cmd="claude", timeout=1)
    monkeypatch.setattr(prov.subprocess, "run", boom)
    out = prov_inst.complete("x", model="m", max_turns=1, timeout=1, tools_on=False)
    assert out == ""
    starts = [e for e in log.events if e["type"] == "llm_call_start"]
    # A provider that dies mid-call is a prime stall candidate — the open event
    # must already be on disk when it happens, even though no llm_call (close)
    # event ever follows.
    assert len(starts) == 1
    assert not any(e["type"] == "llm_call" for e in log.events)


def test_complete_emits_llm_call_with_cost_and_tokens(monkeypatch):
    log = _RecLog()
    prov_inst = ClaudeCodeProvider(event_log=log)
    fake_stdout = json.dumps({"is_error": False, "result": "ok",
                              "total_cost_usd": 0.0123, "num_turns": 4,
                              "usage": {"input_tokens": 1500, "output_tokens": 300}})
    monkeypatch.setattr("amaterasu.agent.provider.subprocess.run",
                        lambda *a, **k: SimpleNamespace(stdout=fake_stdout, stderr="", returncode=0))
    out = prov_inst.complete("hi", model="claude-opus-4-8")
    assert out == "ok"
    calls = [e for e in log.events if e["type"] == "llm_call"]
    assert len(calls) == 1
    d = calls[0]["detail"]
    assert d["cost_usd"] == 0.0123 and d["num_turns"] == 4
    assert d["input_tokens"] == 1500 and d["output_tokens"] == 300
    assert d["model"] == "claude-opus-4-8"
    assert calls[0]["phase"] == "hunt" and calls[0]["host"] == "api.x"
