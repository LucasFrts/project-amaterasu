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


# --- Corpus (bugbountydaily + watchstack-cve) drift guard ---------------------
# The skill manifest above covers only the arsenal SKILL.md files. The two
# writeup/CVE corpora had no drift guard, so an edited/added writeup could leave
# the ChromaDB index stale with nothing detecting it. Path derived from the skill
# manifest's dir so this needs no config.py change.
CORPUS_MANIFEST = SKILL_MANIFEST.parent / "corpus-manifest.json"

_CORPUS_SOURCES = ("bbd", "watchstack")


def compute_corpus_hashes() -> dict[str, str]:
    """'<source>/<filename>' -> sha256 for every bbd + watchstack post.

    Reuses ingest._iter_corpus (the single source of truth for corpus file
    discovery) so this hasher can never drift from what `ingest` walks. The
    import is deferred to keep the lightweight skill-manifest path free of
    ingest's heavy deps. Returns {} when neither corpus dir is present.
    """
    from amaterasu.rag.ingest import _iter_corpus
    out: dict[str, str] = {}
    for path, source in _iter_corpus(None):
        if source not in _CORPUS_SOURCES:
            continue
        out[f"{source}/{path.name}"] = hashlib.sha256(path.read_bytes()).hexdigest()
    return out


def write_corpus_manifest() -> None:
    CORPUS_MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    CORPUS_MANIFEST.write_text(
        json.dumps(compute_corpus_hashes(), indent=2, sort_keys=True))


def read_corpus_manifest() -> dict[str, str] | None:
    if not CORPUS_MANIFEST.exists():
        return None
    return json.loads(CORPUS_MANIFEST.read_text())
