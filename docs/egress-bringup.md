# Egress layer — bring-up & leak test

The host runs NO VPN. The egress layer is the only thing between a tool and your
real IP. Verify it before hunting.

## 1. Build the VPNGate pool + haproxy.cfg
From the PARENT dir of this repo:
    python3 -m amaterasu.arsenal.egress.build_pool
Writes `arsenal/docker/egress/ovpn/relay-*.ovpn` and `arsenal/docker/egress/haproxy.cfg`.
Re-run any time to refresh (relays die often).

## 2. ProtonVPN creds (trusted tier)
Put your ProtonVPN WireGuard key in the gitignored `.env`:
    PROTONVPN_WIREGUARD_PRIVATE_KEY=...

## 3. Bring it up
    docker compose -f arsenal/docker/docker-compose.yml up -d
Wait for `proton-egress` and `egress-*` to report healthy:
    docker compose -f arsenal/docker/docker-compose.yml ps

## 4. LEAK TEST (do this before every engagement)
Find your real IP first (on the host, no VPN): `curl -s https://api.ipify.org`

a) proxy tier must show a VPNGate IP (NOT your real IP):
    docker exec -e HTTP_PROXY=http://haproxy:8888 -e HTTPS_PROXY=http://haproxy:8888 \
      amaterasu-arsenal curl -s https://api.ipify.org ; echo
b) bypass attempt must FAIL (default-deny firewall — proves no bare-IP leak):
    docker exec amaterasu-arsenal curl -s --max-time 8 https://api.ipify.org ; echo "exit=$?"
   Expected: empty output, non-zero exit (blocked).
c) direct tier (scanner netns) must show your ProtonVPN IP:
    docker exec amaterasu-arsenal-scan curl -s https://api.ipify.org ; echo

If (b) returns ANY IP, STOP — the firewall is not sealing egress; do not hunt.
