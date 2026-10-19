from amaterasu.agent.fallback_provider import FallbackProvider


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
