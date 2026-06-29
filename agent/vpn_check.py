"""Egress healthcheck + positive leak check. The host has no VPN, so before any
tool runs against a target the orchestrator confirms (a) the selected egress
endpoint is reachable and (b) the public IP seen through it is NOT the operator's
real IP. All side-effecting calls are injectable so unit tests run offline."""
from __future__ import annotations

import subprocess


def check_connectivity(endpoint: str, timeout: float = 3.0, *,
                       run_fn=None) -> bool:
    """True if a TCP connect to endpoint 'host:port' succeeds within timeout.
    Tolerates a scheme prefix (e.g. 'http://haproxy:8888') — the scheme is
    stripped before parsing host and port."""
    if run_fn is None:
        run_fn = subprocess.run
    endpoint = endpoint.rsplit("://", 1)[-1]
    host, _, port = endpoint.partition(":")
    port = port or "8888"
    try:
        p = run_fn(["nc", "-z", "-w", str(int(timeout)), host, port],
                   capture_output=True, timeout=timeout + 1)
    except (subprocess.TimeoutExpired, OSError):
        return False
    return getattr(p, "returncode", 1) == 0


def egress_public_ip(*, fetch_fn) -> str | None:
    """Public IP seen through the egress. `fetch_fn` performs the actual GET
    (through the proxy) and returns the IP string; any failure → None."""
    try:
        ip = fetch_fn()
    except Exception:
        return None
    return (ip or "").strip() or None


def assert_not_real_ip(seen_ip: str | None, real_ip: str | None) -> bool:
    """Safe iff we positively saw a public IP and it differs from the real one."""
    return bool(seen_ip) and seen_ip != real_ip
