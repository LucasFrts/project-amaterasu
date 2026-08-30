"""Real egress verdict for the orchestrator gate: confirms the selected tier both
REACHES its exit AND masks the operator's real public IP. Pure logic with all I/O
injected so it is offline-testable; thin default I/O wiring is provided for
production. Fail-closed: any uncertainty resolves to 'unsafe' (False)."""
from __future__ import annotations

import subprocess
import urllib.request

from amaterasu.agent.vpn_check import assert_not_real_ip, egress_public_ip
from amaterasu.arsenal.config import CONTAINER as ARSENAL_CONTAINER
from amaterasu.arsenal.egress.config import (EGRESS_IP_ECHO_URL, PROXY_URL,
                                             SCAN_CONTAINER)

_UNSET = object()
EGRESS_FETCH_ATTEMPTS = 3   # retries over haproxy's rotation before fail-closing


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
    """Exit public IP as seen THROUGH `tier`.

    Both tiers fetch from INSIDE a container, never from the host: the proxy
    (`haproxy`) and the proton exit are only reachable on the compose network,
    and the arsenal container is the path real recon tools actually egress
    through, so this measures the true exit IP. The host cannot resolve
    `haproxy` nor route through the proton netns, so a host-side fetch always
    fails closed — which is exactly the false "egress down" this avoids."""
    container = SCAN_CONTAINER if tier == "direct" else ARSENAL_CONTAINER
    # proxy tier curls through haproxy (resolvable only in-container); direct
    # tier rides the proton netns the scan container shares, so no proxy flag.
    proxy_args = [] if tier == "direct" else ["-x", PROXY_URL]

    def _fetch() -> str:
        # VPNGate relays are flaky/slow; one slow exit must not fail-close the
        # whole run. HAProxy round-robins + auto-ejects dead backends, so each
        # retry opens a fresh connection that lands on a (likely healthy) relay.
        # Return the first non-empty body; "" only after every attempt is empty.
        for _ in range(EGRESS_FETCH_ATTEMPTS):
            r = subprocess.run(
                ["docker", "exec", container, "curl", "-s", *proxy_args,
                 "--max-time", "5", EGRESS_IP_ECHO_URL],
                capture_output=True, text=True, timeout=8)
            body = r.stdout.strip()
            if body:
                return body
        return ""
    return _fetch


def default_connect_fn(tier: str):
    """Reachability of `tier`'s exit. Confirms the container that carries this
    tier's traffic is up; the actual exit reachability + IP masking is proven by
    `default_proxy_fetch_fn` (empty body -> fail closed)."""
    container = SCAN_CONTAINER if tier == "direct" else ARSENAL_CONTAINER

    def _up() -> bool:
        r = subprocess.run(["docker", "exec", container, "true"],
                           capture_output=True, timeout=6)
        return r.returncode == 0
    return _up


def bootstrap_real_ip(*, bare_fetch_fn) -> str | None:
    """The operator's real public IP via a direct fetch; None only after every
    attempt fails or returns empty (treated as unsafe by egress_safe). Retried
    like default_proxy_fetch_fn: a single flaky direct request must not
    fail-close the whole run's recon+fingerprint phases, since the verdict is
    bootstrapped once and cached for the run."""
    for _ in range(EGRESS_FETCH_ATTEMPTS):
        try:
            ip = (bare_fetch_fn() or "").strip()
        except Exception:
            continue
        if ip:
            return ip
    return None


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
