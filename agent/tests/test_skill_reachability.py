"""Spec 5 Task 3 — no auto-inject skill is decorative: every one is rule-emittable."""
import pytest

from amaterasu.agent import personas as p
from amaterasu.agent import vuln_catalog as vc


def test_catalog_skills_all_resolve_and_exist():
    for cls, meta in vc.CATALOG.items():
        assert p.skill_dir_for(cls), f"catalog class {cls} does not resolve to a skill"


def test_role_skills_exist():
    from amaterasu.agent.config import SKILLS_DIR
    from pathlib import Path
    for skill in p._ROLE_SKILL.values():
        assert (Path(SKILLS_DIR) / skill / "SKILL.md").exists(), f"missing role skill {skill}"


@pytest.mark.xfail(reason="orphan vuln classes wired in Task 4", strict=True)
def test_every_auto_inject_skill_is_emittable():
    # A skill is reachable iff some emittable class maps to it via skill_dir_for.
    reachable = {p.skill_dir_for(c) for c in p.emittable_classes()}
    reachable.discard(None)
    reachable |= set(p._ROLE_SKILL.values())       # role skills reach via their role
    reachable |= set(p._HUNT_DEFAULTS)             # name-only rag pulls
    orphans = p.auto_inject_skills() - reachable
    assert not orphans, (
        f"auto-inject skills with NO emitting rule (wire a rule or mark reference): "
        f"{sorted(orphans)}")
