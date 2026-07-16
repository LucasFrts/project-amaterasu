"""Resolve the base URL a deterministic tool should target for a host.

Default is `https://<host>` (every existing internet target is unchanged). A
run-level override `AMATERASU_TARGET_BASE` (set by the orchestrator from
--target-base) lets the pipeline point at a loopback / HTTP / nonstandard-port
target, e.g. the eval harness's `http://localhost:3000`."""
from __future__ import annotations

import os
from urllib.parse import urlsplit


def target_url(host: str, base: str | None = None) -> str:
    base = base or os.environ.get("AMATERASU_TARGET_BASE")
    if base and urlsplit(base).scheme not in ("http", "https"):
        print(f"targeturl: --target-base {base!r} has no scheme; assuming http:// "
              "(a scheme-less base would drop every lead at the url guard).")
        base = "http://" + base
    return base if base else "https://" + host


def loopback_host_egress(base: str | None = None) -> bool:
    """True when the run targets a loopback --target-base with egress off (the eval
    harness). In this mode the active-probe tools (the DeepSeek shell sandbox and
    the replay send_fn) must reach the target on the HOST — not via the arsenal
    container's own loopback or the egress proxy, neither of which can see the
    host's localhost:PORT service (Bug 2). The arsenal recon runner already makes
    the same switch (runner.py HOST_EXEC). Real internet targets run egress != off,
    so this is False for them and their container/proxy path is unchanged."""
    if os.environ.get("AMATERASU_EGRESS") != "off":
        return False
    from amaterasu.arsenal.runner import _is_loopback_target
    return _is_loopback_target(base or os.environ.get("AMATERASU_TARGET_BASE"))
