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


def chrome_should_egress_proxy(base: str | None = None) -> bool:
    """Whether chrome-devtools-mcp must route through the egress proxy.

    True (proxy on) for every REAL target — the host has NO VPN, so a bare
    chrome would leak the real IP (the IP-leak guard asserted in
    test_chrome_mcp_egress.py). The ONE exception is a loopback --target-base with
    egress off (the eval harness): the proxy fronts a VPN exit node whose own
    localhost is NOT the host's target, so a proxied chrome nav to localhost:PORT
    hangs/500s (the 2026-07-16 deterministic eval hang). Loopback traffic never
    leaves the host, so chrome goes direct there — mirroring loopback_host_egress,
    which the recon runner and replay send_fn already honor."""
    return not loopback_host_egress(base)


def strip_chrome_proxy_args(args: list[str]) -> list[str]:
    """Drop --proxyServer=… from a chrome-devtools-mcp argv (loopback goes direct).
    WebRTC hardening / headless flags are left untouched."""
    return [a for a in args if not a.startswith("--proxyServer=")]


def materialize_chrome_bundle(bundle_path, out_dir, base: str | None = None):
    """Return an MCP-config path with chrome egress resolved for this run.

    Real target: the original path unchanged (proxy stays — IP-leak guard). Loopback
    + egress off: write a copy of the registry with the chrome server's
    --proxyServer stripped and return THAT path, so the static registry (and every
    real target) keeps the guard intact."""
    import json
    from pathlib import Path
    if chrome_should_egress_proxy(base):
        return bundle_path
    cfg = json.loads(Path(bundle_path).read_text())
    chrome = cfg.get("mcpServers", {}).get("chrome")
    if chrome and "args" in chrome:
        chrome["args"] = strip_chrome_proxy_args(chrome["args"])
    out = Path(out_dir) / "amaterasu-mcp.loopback.json"
    out.write_text(json.dumps(cfg, indent=2))
    return out
