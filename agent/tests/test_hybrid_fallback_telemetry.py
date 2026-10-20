"""HybridProvider's local->DeepSeek fallback is silent (`except Exception: pass`),
so a broken/absent Ollama looks exactly like a healthy hybrid run in the trace:
every call is served by DeepSeek and nothing says so. These tests pin the
`provider_hybrid` subsystem counters that make the fallback rate measurable."""
from __future__ import annotations

import pytest

from amaterasu.agent.config import MODEL_CHEAP, MODEL_MID, LOCAL_DEAD_CONSECUTIVE_CAP
from amaterasu.agent.ollama_provider import HybridProvider


class _Elog:
    def __init__(self):
        self.events = []
        self._current_host = None
        self._current_phase = None

    def emit(self, type, *, host=None, phase=None, detail=None, parent=None):
        self.events.append({"type": type, "host": host, "phase": phase,
                            "detail": detail or {}})
        return "e0"

    def subsystem(self, name, *, host=None, phase=None, **counters):
        self.emit("subsystem", host=host, phase=phase,
                  detail={"name": name, **counters})


class _FakeDeepSeek:
    def __init__(self):
        self._executor = None
        self.last_cost_usd = None
        self.last_thoughts = []
        self.event_log = None
        self.calls = []

    def complete(self, prompt, *, model, max_turns=40, timeout=600,
                 tools_on=False, thinking=None):
        self.calls.append(model)
        return "deepseek-answer"


def _hybrid(elog, ollama_result):
    ds = _FakeDeepSeek()
    p = HybridProvider(ds, base_url="http://x/v1", model="qwen3.5:2b",
                       event_log=elog)

    def _fake(prompt, *, max_turns, timeout):
        if isinstance(ollama_result, Exception):
            raise ollama_result
        return ollama_result, 1          # (text, num_turns) — _complete_ollama contract

    p._complete_ollama = _fake
    return p, ds


def _subsystems(elog, name="provider_hybrid"):
    return [e["detail"] for e in elog.events
            if e["type"] == "subsystem" and e["detail"].get("name") == name]


def test_local_success_records_served_ollama():
    elog = _Elog()
    p, ds = _hybrid(elog, "local-answer")
    assert p.complete("hi", model=MODEL_CHEAP) == "local-answer"
    assert ds.calls == []
    assert _subsystems(elog) == [{"name": "provider_hybrid", "served": "ollama",
                                 "reason": "ok", "model": "qwen3.5:2b"}]


@pytest.mark.parametrize("result,reason", [
    (RuntimeError("connection refused"), "exception"),
    ("", "empty"),
    ("   ", "empty"),
])
def test_local_failure_records_the_fallback_reason(result, reason):
    elog = _Elog()
    p, ds = _hybrid(elog, result)
    assert p.complete("hi", model=MODEL_CHEAP) == "deepseek-answer"
    assert ds.calls == [MODEL_CHEAP]
    rec = _subsystems(elog)[0]
    assert rec["served"] == "deepseek" and rec["reason"] == reason


def test_non_cheap_tier_is_recorded_as_tier_not_a_failure():
    elog = _Elog()
    p, ds = _hybrid(elog, "local-answer")
    assert p.complete("hi", model=MODEL_MID) == "deepseek-answer"
    rec = _subsystems(elog)[0]
    assert rec["served"] == "deepseek" and rec["reason"] == "tier"


def test_no_event_log_never_raises():
    p, ds = _hybrid(None, RuntimeError("boom"))
    p.event_log = None
    assert p.complete("hi", model=MODEL_CHEAP) == "deepseek-answer"


def test_sustained_local_death_emits_provider_health():
    elog = _Elog()
    p, ds = _hybrid(elog, RuntimeError("500 oom"))
    for _ in range(LOCAL_DEAD_CONSECUTIVE_CAP):
        p.complete("x", model=MODEL_CHEAP)
    health = _subsystems(elog, "provider_health")
    assert len(health) == 1
    assert health[0]["local_dead"] is True
    assert health[0]["consecutive"] >= LOCAL_DEAD_CONSECUTIVE_CAP


def test_local_success_resets_streak_no_health_alarm():
    elog = _Elog()
    p, ds = _hybrid(elog, "ok-answer")
    for _ in range(LOCAL_DEAD_CONSECUTIVE_CAP + 2):
        p.complete("x", model=MODEL_CHEAP)
    assert _subsystems(elog, "provider_health") == []


def test_sustained_death_with_no_event_log_is_silent():
    p, ds = _hybrid(None, RuntimeError("500 oom"))
    for _ in range(LOCAL_DEAD_CONSECUTIVE_CAP + 1):
        assert p.complete("x", model=MODEL_CHEAP) == "deepseek-answer"  # never raises
