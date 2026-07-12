"""Burp exit-path leak guard (deterministic, no Burp MCP client needed).

The host runs NO VPN; the egress mesh is the only IP cover. amaterasu egress-guards
its own send_fn / replay / browser paths, but Burp is an EXTERNAL process — when the
hunt sends via `mcp__burp__send_http1_request`, Burp uses ITS OWN network path. If
Burp has no upstream proxy chained to the egress (127.0.0.1:8888 -> haproxy), every
request exits on the real host IP.

This module reads `ss` output and flags any connection Burp holds to a PUBLIC IP.
When Burp is correctly chained, its only connections are to loopback (127.0.0.1:8888
haproxy + :9876 MCP) and the actual outbound is made inside the egress netns — so a
host-visible Burp->public-IP connection is, by construction, a leak.
"""
from __future__ import annotations

import ipaddress
import re

_USERS_PID = re.compile(r"pid=(\d+)")


def strip_ip(addr: str) -> str:
    """'[::ffff:104.17.117.12]:443' / '10.0.0.1:80' -> bare IP string."""
    a = addr.rsplit(":", 1)[0]          # drop :port
    a = a.strip("[]")
    if a.startswith("::ffff:"):
        a = a[len("::ffff:"):]
    return a


def is_public_ip(ip: str) -> bool:
    """True iff `ip` is a routable public address (not loopback/private/link-local).
    A malformed / non-IP token is treated as NOT public (fail-open on parse, since the
    caller uses this only to *flag* leaks — an unparseable peer is not evidence)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_link_local
                or addr.is_multicast or addr.is_unspecified or addr.is_reserved)


def find_listener_pid(ss_ltnp_text: str, port: int = 9876) -> int | None:
    """PID of the process LISTENing on `port` (Burp's MCP SSE listener) from
    `ss -ltnp` output. None if not found."""
    for ln in ss_ltnp_text.splitlines():
        if f":{port} " in ln or ln.rstrip().endswith(f":{port}"):
            m = _USERS_PID.search(ln)
            if m:
                return int(m.group(1))
    return None


def burp_leak_conns(ss_tnp_text: str, burp_pid: int) -> list[tuple[str, str]]:
    """(peer_ip, peer_port) for every ESTABlished connection owned by `burp_pid`
    whose peer is a PUBLIC IP — i.e. Burp talking directly to a target, bypassing
    egress. Empty list == no leak observed."""
    leaks: list[tuple[str, str]] = []
    for ln in ss_tnp_text.splitlines():
        if "ESTAB" not in ln:
            continue
        m = _USERS_PID.search(ln)
        if not m or int(m.group(1)) != burp_pid:
            continue
        # ss columns: State Recv-Q Send-Q Local Peer users:(...)
        parts = ln.split()
        if len(parts) < 5:
            continue
        peer = parts[4]
        ip = strip_ip(peer)
        if is_public_ip(ip):
            port = peer.rsplit(":", 1)[-1]
            leaks.append((ip, port))
    return leaks
