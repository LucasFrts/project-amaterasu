"""BUG#2 (2026-10-20): a fatally-exhausted LLM provider (402 balance / 401-403
auth) must ABORT the eval before scoring, not limp to a bogus confirmed=0
scorecard. assert_llm_engaged is the honesty invariant (sibling of
assert_source_provenance). See project_juiceshop_402_invalid_run."""
from __future__ import annotations

import pytest

from amaterasu.eval.run_eval import assert_llm_engaged


def test_fatal_limit_hit_raises_before_scoring():
    events = [{"type": "limit_hit",
               "detail": {"marker": "Error 402 Insufficient Balance",
                          "fatal": True, "reason": "insufficient_balance"}}]
    with pytest.raises(RuntimeError, match="fatally exhausted"):
        assert_llm_engaged(events)


def test_auth_fatal_also_raises():
    events = [{"type": "limit_hit", "detail": {"fatal": True, "reason": "auth"}}]
    with pytest.raises(RuntimeError):
        assert_llm_engaged(events)


def test_late_fatal_after_judgment_does_not_raise():
    # A 402 that hits LATE (e.g. at report) after real hunt judgment already ran
    # is NOT a dead-on-arrival run — it has usable findings and is scored normally.
    # (Also the hybrid case: cheap tier served by ollama, DeepSeek 402 only later.)
    events = [{"type": "llm_call", "detail": {"model": "deepseek-v4-pro"}},
              {"type": "llm_call", "detail": {"model": "deepseek-v4-pro"}},
              {"type": "limit_hit",
               "detail": {"fatal": True, "reason": "insufficient_balance"}}]
    assert_llm_engaged(events)  # no raise — judgment preceded the fatal event


def test_soft_turn_cap_does_not_raise():
    # A non-fatal turn-cap is a normal event — the run still had real judgment.
    events = [{"type": "limit_hit", "detail": {"fatal": False, "reason": ""}},
              {"type": "llm_call", "detail": {"model": "deepseek-v4-pro"}}]
    assert_llm_engaged(events)  # no raise


def test_clean_run_does_not_raise():
    assert_llm_engaged([{"type": "llm_call", "detail": {}}])
    assert_llm_engaged([])
    assert_llm_engaged(None)
