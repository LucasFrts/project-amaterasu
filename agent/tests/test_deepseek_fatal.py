"""A 402 (insufficient balance) / 401 (auth) from DeepSeek must fail LOUD — a
limit_hit tagged fatal + a provider_health alarm — not masquerade as a soft
turn-cap that silently caps every hunt and emits a bogus scorecard."""
import json

from amaterasu.agent.deepseek.provider import DeepSeekProvider, LimitHit
from amaterasu.agent.telemetry import EventLog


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


class _Boom402:
    """create() raises a 402 (insufficient balance) like the openai client does —
    a non-429 Exception carrying status_code=402. create_fn maps it to a fatal
    LimitHit (unrecoverable), so complete_ex must latch after the FIRST hit."""
    def __init__(self):
        self.calls = 0
        self.chat = self
        self.completions = self

    def create(self, **kwargs):
        self.calls += 1
        exc = Exception("Error code: 402 - Insufficient Balance")
        exc.status_code = 402
        raise exc


class _BoomSoft:
    """create() raises a plain soft LimitHit (turn-cap class, non-fatal) — this
    must NOT latch; the next call still reaches the API."""
    def __init__(self):
        self.calls = 0
        self.chat = self
        self.completions = self

    def create(self, **kwargs):
        self.calls += 1
        raise LimitHit("ran out of turns")  # non-fatal default


def test_fatal_latches_and_short_circuits(tmp_path):
    # First fatal 402 hits the API once, returns ""; the provider then latches so
    # EVERY subsequent complete() short-circuits to "" with NO further API call —
    # stops the ~20 wasted 402 round-trips a drained account otherwise burns.
    log = EventLog(tmp_path)
    client = _Boom402()
    p = DeepSeekProvider(["api.t.com"], client=client, event_log=log)
    assert p.complete("x", model="deepseek-v4-pro", max_turns=3, timeout=30) == ""
    assert client.calls == 1
    assert p.complete("y", model="deepseek-v4-pro", max_turns=3, timeout=30) == ""
    assert client.calls == 1  # latched — no second API call
    assert p.complete_ex("z", model="deepseek-v4-pro", max_turns=3, timeout=30) == ("", None)
    assert client.calls == 1
    # The fatal provider_health alarm fires on the first hit; short-circuits are silent.
    types = [json.loads(l)["type"]
             for l in (tmp_path / "events.jsonl").read_text().splitlines()]
    assert types.count("provider_health") == 1


def test_soft_limit_does_not_latch(tmp_path):
    # A soft (non-fatal) LimitHit must NOT latch — a turn-cap on one lead can't
    # permanently blind the provider for the rest of the run.
    client = _BoomSoft()
    p = DeepSeekProvider(["api.t.com"], client=client, event_log=EventLog(tmp_path))
    assert p.complete("x", model="deepseek-v4-pro", max_turns=3, timeout=30) == ""
    assert p.complete("y", model="deepseek-v4-pro", max_turns=3, timeout=30) == ""
    assert client.calls == 2  # not latched — both calls reached the API
