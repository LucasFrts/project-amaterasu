"""Constants for the containerized egress layer (VPNGate pool + ProtonVPN +
HAProxy). Imported by the fetcher, haproxy generator, runner wrapper, and the
orchestrator healthcheck."""
from __future__ import annotations

from pathlib import Path

EGRESS_MODES = ("proxy", "direct", "off")

# VPNGate pool
VPNGATE_CSV_URL = "https://www.vpngate.net/api/iphone/"
POOL_SIZE = 3                                   # gluetun egress containers in the pool.
# MUST equal the number of egress-N services in arsenal/docker/docker-compose.yml
# (and the relay-N.ovpn files it mounts). build_pool renders one haproxy backend
# per relay; a backend pointing at an egress-N service the compose doesn't define
# makes haproxy fail to resolve it and crash-loop. Grow both together.
COUNTRY_ALLOWLIST = ("US", "NL", "JP", "CA", "GB")
MIN_SCORE = 1_000_000                            # VPNGate "Score" column floor
MIN_UPTIME_MS = 3_600_000                        # 1h uptime floor

# HAProxy front of the pool (one local endpoint, round-robin)
HAPROXY_HOST = "haproxy"
HAPROXY_PORT = 8888
PROXY_URL = f"http://{HAPROXY_HOST}:{HAPROXY_PORT}"

# Trusted tier + forward-looking raw-SYN scanner share the ProtonVPN container
SCAN_CONTAINER = "amaterasu-arsenal-scan"
# Public-IP echo used by the egress leak check (plain-text body = the caller's
# public IP). Fetched DIRECTLY for the operator's real IP and THROUGH each tier
# for the exit IP; the two must differ or the run fails closed.
EGRESS_IP_ECHO_URL = "https://api.ipify.org"
PROTON_CONTAINER = "amaterasu-proton-egress"

# Generated artifacts (gitignored): .ovpn pool + rendered haproxy.cfg
EGRESS_DIR = Path(__file__).resolve().parent.parent / "docker" / "egress"
OVPN_POOL_DIR = EGRESS_DIR / "ovpn"
HAPROXY_CFG = EGRESS_DIR / "haproxy.cfg"
