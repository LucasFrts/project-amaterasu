"""HybridProvider circuit-breaker: after LOCAL_DEAD_CONSECUTIVE_CAP consecutive
cheap-tier local failures, the local tier latches OFF for the rest of the run and
every subsequent CHEAP call goes straight to deepseek — no 60s local probe. The
latch is sticky: once off, no local attempt is made, so no later success can
un-latch it ("cai do deterministico como era antes nestas fases do ollama instavel")."""
import types

from amaterasu.agent.ollama_provider import HybridProvider
from amaterasu.agent.config import MODEL_CHEAP, LOCAL_DEAD_CONSECUTIVE_CAP as CAP


def _hybrid(monkeypatch, local_calls):
    ds = types.SimpleNamespace(
        _executor=object(), event_log=None, last_cost_usd=None, last_thoughts=None,
        complete=lambda *a, **k: "DS", close=lambda: None)
    h = HybridProvider(ds, base_url="http://x/v1", model="m")

    def boom(*a, **k):
        local_calls.append(1)
        raise RuntimeError("local dead")

    monkeypatch.setattr(h, "_complete_ollama", boom)
    return h


def test_latch_trips_after_cap_consecutive_failures(monkeypatch):
    calls = []
    h = _hybrid(monkeypatch, calls)
    for _ in range(CAP):
        assert h.complete("p", model=MODEL_CHEAP) == "DS"
    assert h._local_latched_off is True
    assert len(calls) == CAP


def test_latched_off_skips_local_probe(monkeypatch):
    calls = []
    h = _hybrid(monkeypatch, calls)
    for _ in range(CAP):
        h.complete("p", model=MODEL_CHEAP)
    before = len(calls)
    h.complete("p", model=MODEL_CHEAP)
    assert len(calls) == before


def test_latch_is_sticky_no_local_after_trip(monkeypatch):
    calls = []
    h = _hybrid(monkeypatch, calls)
    for _ in range(CAP):
        h.complete("p", model=MODEL_CHEAP)
    for _ in range(5):
        assert h.complete("p", model=MODEL_CHEAP) == "DS"
    assert len(calls) == CAP
