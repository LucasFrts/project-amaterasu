import json
from types import SimpleNamespace
from unittest.mock import patch

from amaterasu.agent.deepseek.provider import DeepSeekProvider
from amaterasu.agent.fallback_provider import FallbackProvider
from amaterasu.agent.provider import ClaudeCodeProvider
from amaterasu.agent.telemetry import EventLog


def _events_from(tmp_path) -> list[dict]:
    lines = (tmp_path / "events.jsonl").read_text().splitlines()
    return [json.loads(l) for l in lines]


def _unpaired_call_ids(events: list[dict]) -> set:
    """Every llm_call_start's call_id that has no matching llm_call OR
    llm_call_aborted — the invariant this suite pins."""
    opened = {e["detail"]["call_id"] for e in events if e["type"] == "llm_call_start"}
    closed = {e["detail"]["call_id"] for e in events
             if e["type"] in ("llm_call", "llm_call_aborted")}
    return opened - closed


class _DsMsg:
    def __init__(self, content): self.content, self.tool_calls = content, None


class _DsChoice:
    def __init__(self, msg): self.message = msg


class _DsResp:
    def __init__(self, content):
        self.choices = [_DsChoice(_DsMsg(content))]
        self.usage = SimpleNamespace(prompt_tokens=10, completion_tokens=5)


class _DsClient:
    """Mimics the OpenAI SDK shape DeepSeekProvider expects."""
    def __init__(self, content):
        self.content = content
        self.chat = self
        self.completions = self

    def create(self, **kwargs):
        return _DsResp(self.content)


def _deepseek_fallback(event_log, result_json):
    p = DeepSeekProvider([], client=_DsClient(result_json))
    p.event_log = event_log
    return p


def test_primary_timeout_leaves_no_dangling_call_id(tmp_path):
    """Real ClaudeCodeProvider primary (mocked subprocess.run raising a
    timeout) + real DeepSeekProvider fallback: the primary's own except
    block closes ITS OWN call_id with llm_call_aborted before FallbackProvider
    ever falls through — the wrapper does nothing telemetry-special."""
    log = EventLog(tmp_path)
    prim = ClaudeCodeProvider()
    fb = _deepseek_fallback(log, '```json\n{"ok": "DS ANSWER"}\n```')
    p = FallbackProvider(prim, fb, primary_model="claude-opus-5-5",
                         fallback_model="deepseek-v4-pro")
    p.event_log = log   # propagates to prim/fb via _propagate_event_log

    def boom(*a, **k):
        raise __import__("subprocess").TimeoutExpired(cmd="claude", timeout=1)
    with patch("amaterasu.agent.provider.subprocess.run", boom):
        out = p.complete("x", model="m")
    assert "DS ANSWER" in out

    events = _events_from(tmp_path)
    starts = [e for e in events if e["type"] == "llm_call_start"]
    ends = [e for e in events if e["type"] == "llm_call"]
    aborted = [e for e in events if e["type"] == "llm_call_aborted"]
    assert len(starts) == 2
    assert len(ends) == 1          # the deepseek fallback's own close
    assert len(aborted) == 1       # the primary's own abandoned-attempt close
    assert aborted[0]["detail"]["tier"] == "claude_code"
    assert aborted[0]["detail"]["reason"] == "timeout"
    assert not _unpaired_call_ids(events)


def test_primary_whitespace_result_leaves_no_dangling_call_id(tmp_path):
    """The primary genuinely completes and returns a real-but-whitespace
    result — NOT abandonment, so it closes normally with a plain llm_call
    (ClaudeCodeProvider's ordinary success path). FallbackProvider still
    falls through (whitespace fails its own `.strip()` check), opening a
    second, separately-paired call. Two complete pairs, zero aborts."""
    log = EventLog(tmp_path)
    prim = ClaudeCodeProvider()
    fb = _deepseek_fallback(log, '```json\n{"ok": "DS ANSWER"}\n```')
    p = FallbackProvider(prim, fb, primary_model="claude-opus-5-5",
                         fallback_model="deepseek-v4-pro")
    p.event_log = log

    fake_result = SimpleNamespace(
        stdout=json.dumps({"result": "   ", "num_turns": 1}), stderr="", returncode=0)
    with patch("amaterasu.agent.provider.subprocess.run", return_value=fake_result):
        out = p.complete("x", model="m")
    assert "DS ANSWER" in out

    events = _events_from(tmp_path)
    starts = [e for e in events if e["type"] == "llm_call_start"]
    ends = [e for e in events if e["type"] == "llm_call"]
    aborted = [e for e in events if e["type"] == "llm_call_aborted"]
    assert len(starts) == 2
    assert len(ends) == 2          # both attempts closed normally — neither abandoned
    assert len(aborted) == 0
    assert not _unpaired_call_ids(events)


class _P:   # minimal fake provider
    def __init__(self, result=None, exc=None):
        self.result, self.exc, self.calls, self.event_log = result, exc, [], None

    def complete(self, prompt, *, model, max_turns=40, timeout=600, tools_on=False, thinking=None):
        self.calls.append(model)
        if self.exc:
            raise self.exc
        return self.result


class _Elog:
    def __init__(self):
        self.subs = []

    def subsystem(self, name, **f):
        self.subs.append({"name": name, **f})


def test_primary_ok_no_fallback():
    prim, fb = _P(result="OPUS ANSWER"), _P(result="DS")
    p = FallbackProvider(prim, fb, primary_model="claude-opus-5-5", fallback_model="deepseek-v4-pro")
    assert p.complete("x", model="ignored") == "OPUS ANSWER"
    assert prim.calls == ["claude-opus-5-5"] and fb.calls == []


def test_empty_primary_falls_back():
    elog = _Elog()
    prim, fb = _P(result="  "), _P(result="DS ANSWER")   # empty/whitespace -> fallback
    p = FallbackProvider(prim, fb, primary_model="claude-opus-5-5",
                         fallback_model="deepseek-v4-pro", event_log=elog)
    assert p.complete("x", model="ignored") == "DS ANSWER"
    assert fb.calls == ["deepseek-v4-pro"]
    assert any(s["name"] == "provider_health" and s["primary_failed"] for s in elog.subs)


def test_exception_primary_falls_back():
    prim, fb = _P(exc=RuntimeError("boom")), _P(result="DS ANSWER")
    p = FallbackProvider(prim, fb, primary_model="o", fallback_model="d")
    assert p.complete("x", model="m") == "DS ANSWER"


def test_fallback_limithit_does_not_escape():
    prim, fb = _P(result=""), _P(exc=RuntimeError("LimitHit"))
    p = FallbackProvider(prim, fb, primary_model="o", fallback_model="d")
    assert p.complete("x", model="m") == ""   # never raises


def test_both_down_raise_emits_loud_alarm():
    elog = _Elog()
    prim, fb = _P(result=""), _P(exc=RuntimeError("LimitHit fatal 402"))
    p = FallbackProvider(prim, fb, primary_model="o", fallback_model="d", event_log=elog)
    assert p.complete("x", model="m") == ""   # graceful: lets deterministic degrade take over
    assert any(s["name"] == "provider_health" and s.get("both_down") for s in elog.subs)


def test_both_down_empty_fallback_emits_loud_alarm():
    elog = _Elog()
    prim, fb = _P(result=""), _P(result="   ")   # both empty
    p = FallbackProvider(prim, fb, primary_model="o", fallback_model="d", event_log=elog)
    assert p.complete("x", model="m").strip() == ""
    assert any(s["name"] == "provider_health" and s.get("both_down") for s in elog.subs)


def test_event_log_setter_propagates():
    prim, fb = _P(), _P()
    p = FallbackProvider(prim, fb, primary_model="o", fallback_model="d")
    sentinel = object()
    p.event_log = sentinel
    assert prim.event_log is sentinel and fb.event_log is sentinel
