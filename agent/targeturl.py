"""Resolve the base URL a deterministic tool should target for a host.

Default is `https://<host>` (every existing internet target is unchanged). A
run-level override `AMATERASU_TARGET_BASE` (set by the orchestrator from
--target-base) lets the pipeline point at a loopback / HTTP / nonstandard-port
target, e.g. the eval harness's `http://localhost:3000`."""
from __future__ import annotations

import os


def target_url(host: str, base: str | None = None) -> str:
    base = base or os.environ.get("AMATERASU_TARGET_BASE")
    return base if base else "https://" + host
