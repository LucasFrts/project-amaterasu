import json
import subprocess
from unittest.mock import patch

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
    assert len(lines) == 1
    rec = json.loads(lines[0])
    assert rec["type"] == "limit_hit"
    assert "usage limit" in rec["detail"]["marker"]
