# Egress layer — bring-up & leak test

The host runs NO VPN. The egress layer is the only thing between a tool and your
real IP. **This is a required part of setup, not optional** — without it a tool
that ignores the proxy hits the internet from your real IP. Verify it before
every engagement.

## 0. Prerequisites
- **Docker + docker compose v2**, and a Linux kernel with the `tun` module
  (`/dev/net/tun` present). The containers need `NET_ADMIN` (+ `NET_RAW` for the
  scanner) — granted in the compose file.
- **Base image built**: `bugbounty-toolkit:latest` (the arsenal image is built
  FROM it; it adds metasploit + `iptables` for the egress seal).
- **`.env` at the repo root** (`cp .env.example .env`), containing:
  - `PROTONVPN_WIREGUARD_PRIVATE_KEY` — a real ~44-char WireGuard key from the
    ProtonVPN dashboard. Powers `--egress direct` (trusted PoC) **and** the
    raw-SYN/masscan scanner. **Optional**: leave unset and only the `proxy` tier
    works; the direct tier fail-closes (refuses) rather than leaking.
  - `DEEPSEEK_API_KEY` (or your chosen provider) — unrelated to egress but needed
    to hunt.
- **VPNGate pool**: no credentials — it's a free public pool. You only need
  outbound reachability to `vpngate.net` so `build_pool` can fetch relays.
- **Host VPN**: the design assumes NONE. You *can* run a host VPN on top (safe,
  fail-closed double-hop) but it adds latency and a host-VPN drop pauses all
  container egress until it recovers. Pick one layer once the leak test passes.

## 1–3. Bring it up (one command)
Always use the wrapper — a bare `docker compose up` reads `.env` from the wrong
dir (so the Proton key never loads) and won't refresh the relay pool:
    ./arsenal/docker/egress-up.sh
It refreshes the VPNGate pool (`relay-*.ovpn` + `haproxy.cfg`), then brings the
mesh up with the repo-root `.env` wired in. Re-run any time (relays die often).

Wait for `proton-egress` and `egress-*` to report healthy:
    docker compose -f arsenal/docker/docker-compose.yml ps

> NOTE: `POOL_SIZE` in `arsenal/egress/config.py` MUST equal the number of
> `egress-N` services in `docker-compose.yml` (currently 3). Grow both together,
> or haproxy crash-loops on an unresolvable backend.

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
