import json

import pytest

from amaterasu.rag import manifest
from amaterasu.rag.config import SKILL_MANIFEST


def test_compute_skill_hashes_is_stable_and_nonempty():
    h1 = manifest.compute_skill_hashes()
    h2 = manifest.compute_skill_hashes()
    assert h1 and h1 == h2                       # deterministic, covers real skills
    assert all(len(v) == 64 for v in h1.values())  # sha256 hex


def test_skill_index_is_not_drifted():
    stored = manifest.read_manifest()
    if stored is None:
        pytest.skip("no skill manifest yet — run `python3 -m amaterasu.rag.build ingest`")
    current = manifest.compute_skill_hashes()
    assert current == stored, (
        "skills changed since last ingest — run `python3 -m amaterasu.rag.build ingest`")


def test_write_then_read_roundtrip(tmp_path, monkeypatch):
    target = tmp_path / "skill-manifest.json"
    monkeypatch.setattr(manifest, "SKILL_MANIFEST", target)
    manifest.write_manifest()
    assert json.loads(target.read_text()) == manifest.compute_skill_hashes()
    assert manifest.read_manifest() == manifest.compute_skill_hashes()
