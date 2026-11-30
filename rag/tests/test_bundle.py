"""Tests for the RAG corpus bundle (Phase 3 reproducible-install)."""
from __future__ import annotations

import hashlib
import tarfile

import pytest

from amaterasu.rag import bundle
from amaterasu.rag.config import EMBED_MODEL


def test_sha256_file(tmp_path):
    p = tmp_path / "x.bin"
    p.write_bytes(b"amaterasu")
    assert bundle.sha256_file(p) == hashlib.sha256(b"amaterasu").hexdigest()


def test_build_bundle_roundtrip(tmp_path):
    corpus = tmp_path / "knowledge-base" / "demo"
    corpus.mkdir(parents=True)
    (corpus / "post.md").write_text("---\nbbd_id: 1\n---\nbody", encoding="utf-8")
    out = tmp_path / "b.tar.gz"
    m = bundle.build_bundle(out, corpus_dirs=[corpus], base=tmp_path)
    assert out.exists()
    assert m["embed_model"] == EMBED_MODEL
    assert m["sha256"] == bundle.sha256_file(out)
    assert bundle.verify_file(out, m) is True
    with tarfile.open(out) as t:
        assert any("post.md" in n for n in t.getnames())


def test_build_bundle_no_corpus_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        bundle.build_bundle(tmp_path / "b.tar.gz", corpus_dirs=[tmp_path / "nope"])


def test_verify_file_detects_tamper(tmp_path):
    p = tmp_path / "b.tar.gz"
    p.write_bytes(b"real")
    m = {"sha256": bundle.sha256_file(p)}
    assert bundle.verify_file(p, m) is True
    p.write_bytes(b"tampered")
    assert bundle.verify_file(p, m) is False


def test_assert_embed_model_matches():
    bundle.assert_embed_model_matches({"embed_model": EMBED_MODEL})  # no raise
    with pytest.raises(RuntimeError):
        bundle.assert_embed_model_matches({"embed_model": "other/model"})


class _FakeResp:
    def __init__(self, data): self._data = data
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def read(self): return self._data


def _bundle_bytes(tmp_path):
    corpus = tmp_path / "knowledge-base" / "demo"
    corpus.mkdir(parents=True)
    (corpus / "post.md").write_text("hi", encoding="utf-8")
    out = tmp_path / "src.tar.gz"
    m = bundle.build_bundle(out, corpus_dirs=[corpus], base=tmp_path)
    return out.read_bytes(), m


def test_fetch_bundle_verifies_and_extracts(tmp_path):
    payload, m = _bundle_bytes(tmp_path)
    m["asset_url"] = "https://example/bundle.tar.gz"
    dest = tmp_path / "dest"
    dest.mkdir()
    bundle.fetch_bundle(m, dest_root=dest, opener=lambda url: _FakeResp(payload),
                        bundle_path=tmp_path / 'absent.tar.gz')
    assert (dest / "knowledge-base" / "demo" / "post.md").exists()


def test_fetch_bundle_sha_mismatch_refuses(tmp_path):
    payload, m = _bundle_bytes(tmp_path)
    m["asset_url"] = "https://example/bundle.tar.gz"
    m["sha256"] = "0" * 64  # wrong
    dest = tmp_path / "dest"
    dest.mkdir()
    with pytest.raises(RuntimeError):
        bundle.fetch_bundle(m, dest_root=dest, opener=lambda url: _FakeResp(payload),
                        bundle_path=tmp_path / 'absent.tar.gz')


def test_fetch_bundle_no_url_raises(tmp_path):
    with pytest.raises(ValueError):
        bundle.fetch_bundle({"embed_model": EMBED_MODEL, "asset_url": None},
                            bundle_path=tmp_path / 'absent.tar.gz')


def test_extract_local_verifies_and_extracts(tmp_path):
    payload, m = _bundle_bytes(tmp_path)
    local = tmp_path / "corpus-bundle.tar.gz"
    local.write_bytes(payload)
    dest = tmp_path / "dest"; dest.mkdir()
    bundle.extract_local(m, dest_root=dest, bundle_path=local)
    assert (dest / "knowledge-base" / "demo" / "post.md").exists()


def test_extract_local_sha_mismatch_refuses(tmp_path):
    payload, m = _bundle_bytes(tmp_path)
    m["sha256"] = "0" * 64
    local = tmp_path / "corpus-bundle.tar.gz"; local.write_bytes(payload)
    with pytest.raises(RuntimeError):
        bundle.extract_local(m, dest_root=tmp_path / "d", bundle_path=local)


def test_fetch_prefers_local_bundle_over_download(tmp_path):
    # a present local bundle is used; the opener (download) must NOT be called
    payload, m = _bundle_bytes(tmp_path)
    m["asset_url"] = "https://example/should-not-be-hit.tar.gz"
    local = tmp_path / "corpus-bundle.tar.gz"; local.write_bytes(payload)
    dest = tmp_path / "dest"; dest.mkdir()
    def _boom(url): raise AssertionError("download attempted despite local bundle")
    bundle.fetch_bundle(m, dest_root=dest, opener=_boom, bundle_path=local)
    assert (dest / "knowledge-base" / "demo" / "post.md").exists()
