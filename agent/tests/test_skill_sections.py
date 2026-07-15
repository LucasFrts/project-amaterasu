"""Spec 5 Task 1 — section-aware skill loader (dedicated budget, head-cut fallback)."""
from amaterasu.agent import personas as p
from amaterasu.agent.config import SKILL_BUDGET_CHARS, SKILL_BUDGET_CHARS_DEDICATED


def test_dedicated_sqli_carries_actionable_sections_over_headcut():
    name = p.skill_dir_for("sqli")                 # -> sqli-hunting (canonical headings)
    headcut = p.load_skill(name)                    # 6000-char head-cut
    sections = p.load_skill_sections(name, budget=SKILL_BUDGET_CHARS_DEDICATED)
    assert "Attack Surface Signals" in sections
    assert "Payload & Detection Patterns" in sections
    assert len(sections) > len(headcut)             # depth beyond the intro reaches the agent


def test_non_canonical_skill_falls_back_to_headcut():
    name = p.skill_dir_for("request-smuggling")     # thin, numbered headings (no canonical)
    assert name is not None
    sections = p.load_skill_sections(name, budget=SKILL_BUDGET_CHARS_DEDICATED)
    # falls back to the head-cut of the same budget (no priority section matched)
    assert sections == p.load_skill(name, budget=SKILL_BUDGET_CHARS_DEDICATED)


def test_sections_respect_budget():
    name = p.skill_dir_for("xss")
    small = p.load_skill_sections(name, budget=1200)
    assert len(small) <= 1200


def test_build_context_dedicated_uses_sections_nondedicated_unchanged():
    base = p.build_context("hunt", "sqli")                          # head-cut path
    assert p.build_context("hunt", "sqli", dedicated=False) == base  # unchanged
    ded = p.build_context("hunt", "sqli", dedicated=True,
                          skill_budget=SKILL_BUDGET_CHARS_DEDICATED)
    assert len(ded) > len(base)                                     # fuller skill
    assert "Attack Surface Signals" in ded
