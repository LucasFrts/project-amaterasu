"""Spec 4 Task 3 — dedicated/skill_budget seam is threaded but behavior-neutral."""
from amaterasu.agent import personas as p
from amaterasu.agent.config import SKILL_BUDGET_CHARS


def test_load_skill_default_budget_unchanged():
    # A real skill dir must exist; use one the catalog resolves.
    name = p.skill_dir_for("sqli")
    assert name is not None
    default = p.load_skill(name)
    assert default == p.load_skill(name, budget=None)          # None == default
    assert len(default) <= SKILL_BUDGET_CHARS


def test_load_skill_explicit_budget_overrides_cut():
    name = p.skill_dir_for("sqli")
    small = p.load_skill(name, budget=100)
    assert len(small) <= 100
    big = p.load_skill(name, budget=SKILL_BUDGET_CHARS * 4)
    assert len(big) >= len(small)                              # larger budget -> >= text


def test_build_context_dedicated_default_is_todays_context():
    base = p.build_context("hunt", "sqli")
    threaded = p.build_context("hunt", "sqli", dedicated=False, skill_budget=None)
    assert threaded == base                                    # no behavior change
