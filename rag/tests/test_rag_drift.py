import json

import pytest

from amaterasu.rag import manifest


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


def test_compute_corpus_hashes_is_stable():
    h1 = manifest.compute_corpus_hashes()
    h2 = manifest.compute_corpus_hashes()
    assert h1 == h2                                  # deterministic
    assert all(len(v) == 64 for v in h1.values())    # sha256 hex (trivially true if empty)


def test_corpora_are_not_drifted():
    current = manifest.compute_corpus_hashes()
    if not current:
        pytest.skip("bbd/watchstack corpora not present in this environment")
    stored = manifest.read_corpus_manifest()
    assert stored is not None, (
        "corpora present but no corpus-manifest.json baseline — run "
        "`python3 -m amaterasu.rag.build ingest` to establish it")
    assert current == stored, (
        "knowledge-base corpora changed since last ingest — the RAG index is "
        "stale; re-run `python3 -m amaterasu.rag.build ingest`")


def test_corpus_write_then_read_roundtrip(tmp_path, monkeypatch):
    target = tmp_path / "corpus-manifest.json"
    monkeypatch.setattr(manifest, "CORPUS_MANIFEST", target)
    manifest.write_corpus_manifest()
    assert json.loads(target.read_text()) == manifest.compute_corpus_hashes()
    assert manifest.read_corpus_manifest() == manifest.compute_corpus_hashes()
