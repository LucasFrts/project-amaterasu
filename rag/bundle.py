"""Phase 3 of reproducible-install: package the scraped corpora snapshot (and
optionally the prebuilt chroma index) into one versioned bundle, and fetch+verify
it on a clean machine.

Why a bundle and not re-scrape: `rag.ingest` reads already-scraped local `.md`
(watchstack-cve CVE data + bugbountydaily posts) — it does NOT scrape. The scrape
was a one-shot capture; re-scraping yields a *different* dataset (feeds drift). So
the `.md` snapshot is the real asset; ship it, then ingest locally (deterministic
given the pinned embed model). The 356M chroma index is an optional fast-path only,
because it is fragile across chroma / sentence-transformers versions.

See docs/superpowers/specs/2026-11-29-reproducible-install-design.md (Phase 3).
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import tarfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from amaterasu.rag.config import (BBD_POSTS, CHROMA_DIR, EMBED_MODEL, WS_POSTS,
                                  _PKG)

# The scraped corpora that are gitignored and must travel in the bundle. Their
# parents (not the posts/ leaves) so the on-disk layout ingest expects is restored.
CORPUS_DIRS = (BBD_POSTS.parent, WS_POSTS.parent)

MANIFEST_PATH = _PKG / "rag" / "bundle.manifest.json"
# The corpora snapshot committed to the (private) repo — a clean clone already has it,
# so fetch_bundle extracts it locally instead of downloading from a release asset.
BUNDLE_PATH = _PKG / "rag" / "corpus-bundle.tar.gz"


def sha256_file(path: str | Path, _chunk: int = 1 << 20) -> str:
    """Streaming SHA-256 of a file (hex). Pure, no global state."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(_chunk), b""):
            h.update(block)
    return h.hexdigest()


def _corpus_commit() -> str:
    """Best-effort repo commit the snapshot was built from (provenance). '' on failure."""
    try:
        return subprocess.check_output(
            ["git", "-C", str(_PKG), "rev-parse", "HEAD"],
            text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        return ""


def build_bundle(out_path: str | Path, *, include_index: bool = False,
                 corpus_dirs=CORPUS_DIRS, index_dir: Path = CHROMA_DIR,
                 base: Path = _PKG) -> dict:
    """Tar+gzip the corpora (and optionally the chroma index) into out_path.

    Archive names are each dir's path relative to `base` (the repo root in real
    use) so extraction under the same base restores the on-disk layout ingest
    expects. Returns a manifest dict (embed_model, sha256, created, corpus_commit,
    include_index, members) — NOT yet carrying the release asset_url, which is
    filled in after the asset is uploaded. Raises if no corpus dir exists.
    """
    out_path = Path(out_path)
    base = Path(base).resolve()
    present = [Path(d) for d in corpus_dirs if Path(d).exists()]
    if not present:
        raise FileNotFoundError(
            f"no corpus dir present to bundle (looked for {list(map(str, corpus_dirs))})")
    members: list[str] = []
    with tarfile.open(out_path, "w:gz") as tar:
        for d in present:
            arc = Path(d).resolve().relative_to(base)
            tar.add(d, arcname=str(arc))
            members.append(str(arc))
        if include_index and Path(index_dir).exists():
            arc = Path(index_dir).resolve().relative_to(base)
            tar.add(index_dir, arcname=str(arc))
            members.append(str(arc))
    return {
        "schema": 1,
        "embed_model": EMBED_MODEL,
        "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "corpus_commit": _corpus_commit(),
        "include_index": bool(include_index and Path(index_dir).exists()),
        "members": members,
        "sha256": sha256_file(out_path),
        "bytes": out_path.stat().st_size,
        "asset_url": None,
    }


def load_manifest(path: str | Path = MANIFEST_PATH) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_manifest(data: dict, path: str | Path = MANIFEST_PATH) -> None:
    Path(path).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def assert_embed_model_matches(manifest: dict) -> None:
    """Fail loud if the bundle was embedded with a different model than configured —
    a mismatched prebuilt index would score silently wrong (anti-goal in the spec)."""
    got = manifest.get("embed_model")
    if got != EMBED_MODEL:
        raise RuntimeError(
            f"bundle embed_model {got!r} != configured {EMBED_MODEL!r}; "
            "the prebuilt index is incompatible — rebuild with `rag build ingest`")


def verify_file(path: str | Path, manifest: dict) -> bool:
    """True iff the on-disk bundle matches the manifest's sha256."""
    expected = manifest.get("sha256")
    return bool(expected) and sha256_file(path) == expected


def extract_local(manifest: dict, dest_root: str | Path = _PKG, *,
                  bundle_path: str | Path = BUNDLE_PATH) -> Path:
    """Verify the sha256 of a bundle already on disk (the repo-committed snapshot) and
    safe-extract it under dest_root. No download. Raises on embed-model or sha mismatch."""
    assert_embed_model_matches(manifest)
    bundle_path = Path(bundle_path)
    if not verify_file(bundle_path, manifest):
        raise RuntimeError(f"bundle sha256 mismatch for {bundle_path} — refusing to extract")
    dest_root = Path(dest_root)
    with tarfile.open(bundle_path, "r:gz") as tar:
        _safe_extractall(tar, dest_root)
    return dest_root


def fetch_bundle(manifest: dict, dest_root: str | Path = _PKG, *,
                 tmp: Path | None = None, opener=urllib.request.urlopen,
                 bundle_path: str | Path = BUNDLE_PATH) -> Path:
    """Make the corpora available under dest_root and return the extraction root.

    Local-first: if the repo-committed bundle (`bundle_path`) is present, verify+extract
    it (no download) — the normal path for a private-repo clean clone. Otherwise fall back
    to downloading the manifest's `asset_url` (a release asset). Raises on a sha / embed-model
    mismatch, or when neither a local bundle nor an asset_url is available. `opener` injectable.
    """
    assert_embed_model_matches(manifest)
    if Path(bundle_path).exists():
        return extract_local(manifest, dest_root, bundle_path=bundle_path)
    url = manifest.get("asset_url")
    if not url:
        raise ValueError("no local bundle and manifest has no asset_url — nothing to fetch "
                         "(build the bundle with `rag build bundle`, or run `rag build ingest`)")
    dest_root = Path(dest_root)
    tmp = tmp or (dest_root / "rag" / "_bundle.tar.gz")
    tmp.parent.mkdir(parents=True, exist_ok=True)
    with opener(url) as r, open(tmp, "wb") as f:
        f.write(r.read())
    if not verify_file(tmp, manifest):
        tmp.unlink(missing_ok=True)
        raise RuntimeError(f"bundle sha256 mismatch for {url} — refusing to extract")
    with tarfile.open(tmp, "r:gz") as tar:
        _safe_extractall(tar, dest_root)
    tmp.unlink(missing_ok=True)
    return dest_root


def _safe_extractall(tar: tarfile.TarFile, dest: Path) -> None:
    """Extract, refusing any member that would escape dest (path traversal guard)."""
    dest = dest.resolve()
    for m in tar.getmembers():
        target = (dest / m.name).resolve()
        if dest not in target.parents and target != dest:
            raise RuntimeError(f"unsafe path in bundle: {m.name}")
    tar.extractall(dest)
