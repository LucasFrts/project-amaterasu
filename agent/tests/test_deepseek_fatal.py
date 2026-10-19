"""A 402 (insufficient balance) / 401 (auth) from DeepSeek must fail LOUD — a
limit_hit tagged fatal + a provider_health alarm — not masquerade as a soft
turn-cap that silently caps every hunt and emits a bogus scorecard."""
from amaterasu.agent.deepseek.provider import DeepSeekProvider, LimitHit


class _FakeLog:
    def __init__(self):
        self.events = []

    def emit(self, etype, **kw):
        self.events.append((etype, kw.get("detail") or {}))


class _Stub:
    pass


def test_limit_hit_carries_fatal_and_reason():
    e = LimitHit("Insufficient Balance", fatal=True, reason="insufficient_balance")
    assert e.fatal is True and e.reason == "insufficient_balance"
    assert LimitHit("turn cap").fatal is False  # default soft


def test_fatal_emits_limit_hit_and_provider_health_alarm():
    stub = _Stub()
    stub._event_log = _FakeLog()
    DeepSeekProvider._emit_limit(stub, "Error 402 Insufficient Balance",
                                 fatal=True, reason="insufficient_balance")
    types = [t for t, _ in stub._event_log.events]
    assert "limit_hit" in types and "provider_health" in types
    lh = next(d for t, d in stub._event_log.events if t == "limit_hit")
    ph = next(d for t, d in stub._event_log.events if t == "provider_health")
    assert lh["fatal"] is True and lh["reason"] == "insufficient_balance"
    assert ph["status"] == "fatal" and ph["reason"] == "insufficient_balance"


def test_soft_limit_emits_only_limit_hit_no_alarm():
    stub = _Stub()
    stub._event_log = _FakeLog()
    DeepSeekProvider._emit_limit(stub, "ran out of turns")  # non-fatal default
    types = [t for t, _ in stub._event_log.events]
    assert types == ["limit_hit"]  # no provider_health alarm for a soft cap
    assert stub._event_log.events[0][1]["fatal"] is False
