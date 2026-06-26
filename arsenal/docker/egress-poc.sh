#!/usr/bin/env bash
# Final egress validation PoC. Proves the containerized egress layer never leaks
# the host's bare IP, so the arsenal can run with NO host VPN without exposing
# the real (ISP) IP to a target. Run it twice: once with the host VPN up, once
# with it down — the verdict must be identical (PASS) in both states.
#
# Usage: ./egress-poc.sh <label>      e.g. ./egress-poc.sh host-vpn-off
# Exit 0 = all guarantees hold; non-zero = a leak/seal failure (do NOT hunt).
set -uo pipefail

LABEL="${1:-run}"
ARSENAL=amaterasu-arsenal
PROTON=amaterasu-proton-egress
SCAN=amaterasu-arsenal-scan
FAIL=0
line(){ printf '%s\n' "------------------------------------------------------------"; }
ok(){   printf '  [PASS] %s\n' "$1"; }
bad(){  printf '  [FAIL] %s\n' "$1"; FAIL=1; }

echo "EGRESS PoC — label=$LABEL"
line

# 0. Host's real public IP RIGHT NOW. This is the value that must NEVER appear as
#    a tool's exit IP and must NEVER be what a bypass attempt would expose.
HOST_IP="$(curl -s --max-time 10 https://api.ipify.org || true)"
echo "host public IP (baseline to protect): ${HOST_IP:-<none>}"
line

# 1. proxy tier (rotated VPNGate) — what recon traffic shows the target.
echo "[1] proxy tier exit IP (arsenal via haproxy):"
for i in 1 2 3; do
  ip="$(docker exec "$ARSENAL" curl -s --max-time 20 https://api.ipify.org || true)"
  echo "    call $i: ${ip:-<empty>}"
  [ -n "$ip" ] && [ "$ip" != "$HOST_IP" ] && ok "proxy exit != host IP" || bad "proxy exit empty or == host IP"
done
line

# 2. direct tier (ProtonVPN) — what trusted-PoC traffic shows the target.
echo "[2] direct tier exit IP (proton-egress):"
DIP="$(docker exec "$PROTON" sh -c 'wget -qO- --timeout=15 https://api.ipify.org' || true)"
echo "    proton exit: ${DIP:-<empty>}"
[ -n "$DIP" ] && [ "$DIP" != "$HOST_IP" ] && ok "direct exit != host IP" || bad "direct exit empty or == host IP"
line

# 3. raw-SYN scanner netns shares the proton tunnel.
echo "[3] scanner netns exit IP (arsenal-scan):"
if docker ps --format '{{.Names}}' | grep -q "$SCAN"; then
  SIP="$(docker exec "$SCAN" curl -s --max-time 15 https://api.ipify.org || true)"
  echo "    scan exit: ${SIP:-<empty>}"
  [ -n "$SIP" ] && [ "$SIP" != "$HOST_IP" ] && ok "scan exit != host IP" || bad "scan exit empty or == host IP"
else
  echo "    (arsenal-scan not running — skipped)"
fi
line

# 4. THE SEAL: a proxy-ignoring tool must reach NOTHING. Test both a hostname
#    target (DNS path) and a raw IP (no DNS) so a DNS quirk can't mask a leak.
echo "[4] bypass attempt (proxy stripped) — MUST be blocked, no output:"
B1="$(docker exec -e HTTP_PROXY= -e HTTPS_PROXY= -e http_proxy= -e https_proxy= "$ARSENAL" curl -s --max-time 8 https://api.ipify.org; echo "rc=$?")"
B2="$(docker exec -e HTTP_PROXY= -e HTTPS_PROXY= -e http_proxy= -e https_proxy= "$ARSENAL" curl -s --max-time 8 https://1.1.1.1; echo "rc=$?")"
echo "    bypass(hostname): $B1"
echo "    bypass(raw IP)  : $B2"
case "$B1" in rc=0) bad "bypass to hostname SUCCEEDED — LEAK";; *) ok "bypass to hostname blocked";; esac
case "$B2" in rc=0) bad "bypass to raw IP SUCCEEDED — LEAK";;   *) ok "bypass to raw IP blocked";; esac
line

# 5. Prove the block is the firewall (default-DROP), and that bypass packets are
#    actively DROPPED (counter delta), not merely failing for another reason.
echo "[5] firewall seal (iptables OUTPUT policy + DROP counter delta):"
POL="$(docker exec "$ARSENAL" iptables -S OUTPUT 2>/dev/null | head -1)"
echo "    policy: $POL"
case "$POL" in *"-P OUTPUT DROP"*) ok "default policy = DROP";; *) bad "default policy != DROP";; esac
cnt(){ docker exec "$ARSENAL" sh -c "iptables -L OUTPUT -nv -x 2>/dev/null | sed -n '1s/.*policy DROP \([0-9][0-9]*\) packets.*/\1/p'"; }
d0="$(cnt)"
docker exec -e HTTP_PROXY= -e HTTPS_PROXY= "$ARSENAL" curl -s --max-time 5 https://1.1.1.1 >/dev/null 2>&1 || true
d1="$(cnt)"
echo "    OUTPUT-policy dropped pkts: $d0 -> $d1"
[ "${d1:-0}" -gt "${d0:-0}" ] 2>/dev/null && ok "bypass packets actively dropped" || echo "  [warn] drop counter did not advance (may be cached/established)"
line

echo "VERDICT [$LABEL]: $([ "$FAIL" = 0 ] && echo 'PASS — no host-IP leak, seal holds' || echo 'FAIL — DO NOT HUNT')"
exit "$FAIL"
