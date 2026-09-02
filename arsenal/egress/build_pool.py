"""CLI: refresh the VPNGate pool and render a matching haproxy.cfg. The HAProxy
backends are named egress-1..N to match the compose service names; backend count
follows the number of .ovpn configs actually written."""
from __future__ import annotations

import sys
from pathlib import Path

from amaterasu.arsenal.egress.config import (HAPROXY_CFG, HAPROXY_PORT,
                                             OVPN_POOL_DIR, POOL_SIZE)
from amaterasu.arsenal.egress.haproxy import write_haproxy_cfg
from amaterasu.arsenal.egress.vpngate import (Relay, fetch_csv, parse_relays,
                                              select_relays, write_pool)


def build_pool(relays: list[Relay]) -> tuple[list[Path], Path]:
    ovpns = write_pool(relays, OVPN_POOL_DIR)
    # Clamp to POOL_SIZE: the backend names must map to egress-N services that
    # docker-compose actually defines. A stale/larger .ovpn pool would otherwise
    # render backends docker cannot resolve, and haproxy crash-loops on startup —
    # taking the entire egress layer (and therefore every hunt) down.
    n = min(len(ovpns), POOL_SIZE)
    backends = [(f"egress-{i + 1}", HAPROXY_PORT) for i in range(n)]
    cfg = write_haproxy_cfg(backends, HAPROXY_CFG)
    return ovpns, cfg


def main(argv: list[str] | None = None) -> int:
    relays = select_relays(parse_relays(fetch_csv()))
    if not relays:
        print("no VPNGate relays passed the filters — widen COUNTRY_ALLOWLIST / "
              "lower MIN_SCORE in arsenal/egress/config.py", file=sys.stderr)
        return 1
    ovpns, cfg = build_pool(relays)
    print(f"wrote {len(ovpns)} relay configs -> {OVPN_POOL_DIR}")
    print(f"wrote haproxy.cfg ({len(ovpns)} backends) -> {cfg}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
