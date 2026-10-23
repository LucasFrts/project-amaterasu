import json

from amaterasu.agent.fallback_provider import FallbackProvider
from amaterasu.agent.telemetry import EventLog


class _RealisticProvider:
    """A fake provider that emits telemetry the way ClaudeCodeProvider/
    DeepSeekProvider actually do: complete_ex ALWAYS opens llm_call_start
    first; on success it closes with a matching llm_call; on failure (raise
    or empty-result) it returns without ever closing — exactly like
    ClaudeCodeProvider's timeout/is_error/limit branches. Needed because the
    minimal `_P` fake above never emits anything, so it can't exercise the
    dangling-start defect this suite pins."""

    def __init__(self, event_log, *, result=None, raises=None):
        self.event_log = event_log
        self.result = result
        self.raises = raises
        self.calls: list[str] = []

    def complete_ex(self, prompt, *, model, max_turns=40, timeout=600,
                    tools_on=False, thinking=None):
        self.calls.append(model)
        from amaterasu.agent.provider import emit_llm_call_start, new_call_id
        call_id = new_call_id()
        emit_llm_call_start(self.event_log, call_id)
        if self.raises:
            raise self.raises
        if self.event_log is not None:
            self.event_log.emit("llm_call", detail={"call_id": call_id, "model": model})
        return self.result, None


def _events_from(tmp_path) -> list[dict]:
    lines = (tmp_path / "events.jsonl").read_text().splitlines()
    return [json.loads(l) for l in lines]


def _unpaired_call_ids(events: list[dict]) -> set:
    opened = {e["detail"]["call_id"] for e in events if e["type"] == "llm_call_start"}
    closed = {e["detail"]["call_id"] for e in events
             if e["type"] in ("llm_call", "llm_call_aborted")}
    return opened - closed


def test_exception_primary_leaves_no_dangling_call_id(tmp_path):
    """The primary raises; the fallback serves the call and the overall
    complete() call succeeds — but the ABANDONED primary attempt's
    llm_call_start must not be left stranded forever."""
    log = EventLog(tmp_path)
    prim = _RealisticProvider(log, raises=RuntimeError("boom"))
    fb = _RealisticProvider(log, result="DS ANSWER")
    p = FallbackProvider(prim, fb, primary_model="o", fallback_model="d")
    p.event_log = log   # propagates to prim/fb via _propagate_event_log
    out = p.complete("x", model="m")
    assert out == "DS ANSWER"
    events = _events_from(tmp_path)
    starts = [e for e in events if e["type"] == "llm_call_start"]
    ends = [e for e in events if e["type"] == "llm_call"]
    aborted = [e for e in events if e["type"] == "llm_call_aborted"]
    assert len(starts) == 2
    assert len(ends) == 1
    assert len(aborted) == 1
    assert aborted[0]["detail"]["tier"] == "primary"
    assert aborted[0]["detail"]["reason"] == "exception"
    assert not _unpaired_call_ids(events)


def test_empty_primary_leaves_no_dangling_call_id(tmp_path):
    """The primary returns "" (its own close never runs, matching
    ClaudeCodeProvider's timeout/is_error/limit branches) — same invariant."""
    log = EventLog(tmp_path)

    class _NeverCloses(_RealisticProvider):
        def complete_ex(self, prompt, *, model, max_turns=40, timeout=600,
                        tools_on=False, thinking=None):
            from amaterasu.agent.provider import emit_llm_call_start, new_call_id
            call_id = new_call_id()
            emit_llm_call_start(self.event_log, call_id)
            return "", None   # no close — matches ClaudeCodeProvider's failure shape

    prim = _NeverCloses(log)
    fb = _RealisticProvider(log, result="DS ANSWER")
    p = FallbackProvider(prim, fb, primary_model="o", fallback_model="d")
    p.event_log = log
    out = p.complete("x", model="m")
    assert out == "DS ANSWER"
    events = _events_from(tmp_path)
    aborted = [e for e in events if e["type"] == "llm_call_aborted"]
    assert len(aborted) == 1
    assert aborted[0]["detail"]["reason"] == "empty"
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
