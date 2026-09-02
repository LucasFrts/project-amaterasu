"""Render an haproxy.cfg that TCP round-robins over the gluetun HTTP proxies and
ejects a relay whose tunnel dropped (per-server `check`). Generated from the live
pool so backend count tracks the number of healthy egress containers."""
from __future__ import annotations

from pathlib import Path

from amaterasu.arsenal.egress.config import HAPROXY_PINNED_PORT, HAPROXY_PORT

_HEADER = """\
global
    log stdout format raw local0
defaults
    mode tcp
    timeout connect 5s
    timeout client 1m
    timeout server 1m
    default-server inter 5s fall 2 rise 2
"""


def render_haproxy_cfg(backends: list[tuple[str, int]], *,
                       frontend_port: int = HAPROXY_PORT,
                       pinned_port: int = HAPROXY_PINNED_PORT) -> str:
    """Two fronts over the same relay pool: `frontend_port` round-robins (recon
    breadth), `pinned_port` always uses the first healthy relay (a stable exit IP,
    which is what a Cloudflare cf_clearance cookie is bound to)."""
    lines = [_HEADER,
             "frontend egress_in",
             f"    bind *:{frontend_port}",
             "    default_backend egress_pool",
             "",
             "frontend egress_in_pinned",
             f"    bind *:{pinned_port}",
             "    default_backend egress_pinned",
             "",
             "backend egress_pool",
             "    balance roundrobin"]
    for i, (host, port) in enumerate(backends):
        lines.append(f"    server egress_{i} {host}:{port} check")
    lines += ["", "backend egress_pinned", "    balance first"]
    for i, (host, port) in enumerate(backends):
        lines.append(f"    server pinned_{i} {host}:{port} check")
    return "\n".join(lines) + "\n"


def write_haproxy_cfg(backends: list[tuple[str, int]], path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_haproxy_cfg(backends), encoding="utf-8")
    return path
