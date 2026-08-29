"""Host<->container path mapping for tools that write output files instead
of returning it on stdout (gowitness --write-jsonl, nmap -oX). The arsenal
container mounts the amaterasu checkout's PARENT at /workspace
(arsenal/docker/docker-compose.yml: `${AMATERASU_DIR:-../../..}:/workspace`)
-- the same parent-relative root agent/cve_match.py already resolves for
CVE_INDEX. A file the runner writes under that mount is visible to both the
container (which wrote it) and this host-side Python process (which reads
it back) at the corresponding path, no extra copy step needed."""
from __future__ import annotations

from pathlib import Path

_REPO_PARENT = Path(__file__).resolve().parent.parent.parent


def evidence_dir(apex_dir: Path) -> Path:
    """Host-side per-program evidence directory, created if absent."""
    d = Path(apex_dir) / "evidence"
    d.mkdir(parents=True, exist_ok=True)
    return d


def container_path(host_path: Path) -> str:
    """The /workspace/... path `host_path` (anywhere under the amaterasu
    checkout's parent) is visible at inside the arsenal container."""
    rel = Path(host_path).resolve().relative_to(_REPO_PARENT)
    return "/workspace/" + str(rel)
