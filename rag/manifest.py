"""Skill-file hash manifest: detect SKILL.md edits made without re-ingesting the
RAG index (a stale index serves outdated guidance)."""
from __future__ import annotations

import hashlib
import json

from amaterasu.rag.config import ARSENAL_SKILLS, SKILL_MANIFEST


def compute_skill_hashes() -> dict[str, str]:
    """relpath (under ARSENAL_SKILLS) -> sha256 for every SKILL.md, sorted."""
    out: dict[str, str] = {}
    for skill_md in sorted(ARSENAL_SKILLS.glob("*/SKILL.md")):
        rel = str(skill_md.relative_to(ARSENAL_SKILLS))
        out[rel] = hashlib.sha256(skill_md.read_bytes()).hexdigest()
    return out


def write_manifest() -> None:
    SKILL_MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    SKILL_MANIFEST.write_text(json.dumps(compute_skill_hashes(), indent=2, sort_keys=True))


def read_manifest() -> dict[str, str] | None:
    if not SKILL_MANIFEST.exists():
        return None
    return json.loads(SKILL_MANIFEST.read_text())
