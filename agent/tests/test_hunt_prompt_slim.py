from amaterasu.agent import config
from amaterasu.agent.config import (SKILL_BUDGET_CHARS_DEDICATED,
                                     HUNT_SKILL_FIT_CAP,
                                     dedicated_skill_budget)
from amaterasu.agent.personas import build_context


def test_dedicated_budget_flag_off_unchanged():
    assert dedicated_skill_budget(slim=False) == SKILL_BUDGET_CHARS_DEDICATED


def test_dedicated_budget_flag_on_capped():
    assert dedicated_skill_budget(slim=True) == min(SKILL_BUDGET_CHARS_DEDICATED,
                                                      HUNT_SKILL_FIT_CAP)


def test_build_context_slim_off_identical(monkeypatch):
    monkeypatch.setattr(config, "HUNT_PROMPT_SLIM", False)
    ctx = build_context("hunt", "ssrf", dedicated=True)
    baseline = build_context("hunt", "ssrf", dedicated=True,
                              skill_budget=SKILL_BUDGET_CHARS_DEDICATED)
    assert ctx == baseline


def test_build_context_slim_on_smaller(monkeypatch):
    monkeypatch.setattr(config, "HUNT_PROMPT_SLIM", False)
    off_ctx = build_context("hunt", "ssrf", dedicated=True)
    monkeypatch.setattr(config, "HUNT_PROMPT_SLIM", True)
    on_ctx = build_context("hunt", "ssrf", dedicated=True)
    assert len(on_ctx) <= len(off_ctx)


def test_explicit_skill_budget_still_wins(monkeypatch):
    monkeypatch.setattr(config, "HUNT_PROMPT_SLIM", True)
    ctx_on = build_context("hunt", "ssrf", dedicated=True, skill_budget=5000)
    monkeypatch.setattr(config, "HUNT_PROMPT_SLIM", False)
    ctx_off = build_context("hunt", "ssrf", dedicated=True, skill_budget=5000)
    assert ctx_on == ctx_off
