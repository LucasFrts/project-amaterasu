"""Real egress verdict for the orchestrator gate: confirms the selected tier both
REACHES its exit AND masks the operator's real public IP. Pure logic with all I/O
injected so it is offline-testable; thin default I/O wiring is provided for
production. Fail-closed: any uncertainty resolves to 'unsafe' (False)."""
from __future__ import annotations

import subprocess
import urllib.request

from amaterasu.agent.vpn_check import (assert_not_real_ip, check_connectivity,
                                       egress_public_ip)
from amaterasu.arsenal.egress.config import (EGRESS_IP_ECHO_URL, HAPROXY_HOST,
                                             HAPROXY_PORT, PROXY_URL,
                                             SCAN_CONTAINER)

_UNSET = object()


def _http_get(url: str, *, proxy: str | None = None, timeout: float = 5.0) -> str:
    handler = urllib.request.ProxyHandler(
        {"http": proxy, "https": proxy} if proxy else {})
    opener = urllib.request.build_opener(handler)
    with opener.open(url, timeout=timeout) as resp:
        return resp.read().decode().strip()


def default_bare_fetch_fn():
    """Real public IP — one DIRECT (un-proxied) GET to the IP echo."""
    return lambda: _http_get(EGRESS_IP_ECHO_URL, proxy=None)


def default_proxy_fetch_fn(tier: str):
    """Exit public IP as seen THROUGH `tier`."""
    if tier == "direct":
        # direct tier routes via the proton-egress scan container; the host can't
        # proxy through it, so fetch from INSIDE the container.
        def _fetch() -> str:
            r = subprocess.run(
                ["docker", "exec", SCAN_CONTAINER, "curl", "-s",
                 "--max-time", "5", EGRESS_IP_ECHO_URL],
                capture_output=True, text=True, timeout=8)
            return r.stdout.strip()
        return _fetch
    # proxy tier: haproxy is an HTTP proxy reachable from the host.
    return lambda: _http_get(EGRESS_IP_ECHO_URL, proxy=PROXY_URL)


def default_connect_fn(tier: str):
    """Reachability of `tier`'s exit."""
    if tier == "direct":
        def _up() -> bool:
            r = subprocess.run(["docker", "exec", SCAN_CONTAINER, "true"],
                               capture_output=True, timeout=6)
            return r.returncode == 0
        return _up
    return lambda: check_connectivity(f"{HAPROXY_HOST}:{HAPROXY_PORT}")


def bootstrap_real_ip(*, bare_fetch_fn) -> str | None:
    """The operator's real public IP via one direct fetch; None on any failure
    or empty body (treated as unsafe by egress_safe)."""
    try:
        ip = bare_fetch_fn()
    except Exception:
        return None
    return (ip or "").strip() or None


def egress_safe(tier: str, *, real_ip, connect_fn, proxy_fetch_fn) -> bool:
    """True IFF `tier` is reachable AND its exit public IP differs from real_ip.
    Fail-closed on every uncertainty."""
    if not real_ip:
        return False
    if not connect_fn():
        return False
    seen = egress_public_ip(fetch_fn=proxy_fetch_fn)   # catches exceptions -> None
    return assert_not_real_ip(seen, real_ip)


def build_vpn_check_fn(tier: str, *, bare_fetch_fn=None, proxy_fetch_fn=None,
                       connect_fn=None):
    """Return the zero-arg callable the orchestrator passes as vpn_check_fn.
    Bootstraps real_ip once and computes the verdict once, both cached for the run
    (one built fn == one tier)."""
    bare_fetch_fn = bare_fetch_fn or default_bare_fetch_fn()
    proxy_fetch_fn = proxy_fetch_fn or default_proxy_fetch_fn(tier)
    connect_fn = connect_fn or default_connect_fn(tier)
    state = {"real_ip": _UNSET, "verdict": _UNSET}

    def _check() -> bool:
        if state["real_ip"] is _UNSET:
            state["real_ip"] = bootstrap_real_ip(bare_fetch_fn=bare_fetch_fn)
        if state["verdict"] is _UNSET:
            state["verdict"] = egress_safe(
                tier, real_ip=state["real_ip"],
                connect_fn=connect_fn, proxy_fetch_fn=proxy_fetch_fn)
        return state["verdict"]

    return _check
