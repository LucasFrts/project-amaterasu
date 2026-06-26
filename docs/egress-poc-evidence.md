# Egress PoC — final validation evidence (2026-06-26)

Run `arsenal/docker/egress-poc.sh <label>` to reproduce. Verdict must be PASS
regardless of host-VPN state — the seal lives in the arsenal container's network
namespace (iptables default-DROP), independent of the host route.

## Run 1 — host VPN UP (ProtonVPN `proton0`, host exit `89.238.156.198`)
| Check | Result |
|---|---|
| proxy tier (arsenal→haproxy→VPNGate) | `219.100.37.245/233/236` (JP, rotating) — ≠ host |
| direct tier (proton-egress) | `155.117.189.110` — ≠ host |
| scanner netns (arsenal-scan) | `155.117.189.110` — ≠ host |
| bypass (proxy stripped), hostname + raw IP | blocked (rc=28) |
| firewall OUTPUT policy | DROP |
| **Verdict** | **PASS** |

## Run 2 — host VPN OFF, host on BARE ISP (`45.182.162.180`)
| Check | Result |
|---|---|
| proxy tier | `219.100.37.245/233/236` — ≠ bare ISP |
| direct tier | `155.117.189.110` — ≠ bare ISP |
| scanner netns | `155.117.189.110` — ≠ bare ISP |
| bypass (proxy stripped), hostname + raw IP | blocked (rc=28) |
| firewall OUTPUT DROP counter (during bypass burst) | 82 → 87 (packets actively dropped) |
| **Verdict** | **PASS** |

## Guarantee
With NO host VPN, the real ISP IP never appears as any tier's exit, and a
proxy-ignoring tool is actively dropped before any packet leaves the container.
Target sees only a VPNGate/Proton IP; the ISP sees only encrypted traffic to the
VPN endpoints, never the target traffic. Safe to hunt without a host VPN.

## Residual: DNS
The container firewall permits the docker resolver (127.0.0.11). Proxy-aware
tools (the runner sets HTTP_PROXY/HTTPS_PROXY) resolve DNS at the gluetun exit —
no leak. A proxy-unaware tool could leak the DNS *query* (metadata) to the ISP
resolver, but its actual connection is still DROPPED — no traffic/IP leak.

## Notes
- Host VPN was ProtonVPN WireGuard (`proton0`) + a separate program OpenVPN
  (`/etc/openvpn/target.ovpn`, left untouched).
- Host Proton and container Proton use DIFFERENT keys (same account, but the
  container key was web-generated as its own .conf) — both tunnels ran
  simultaneously in Run 1, so no per-key bounce. Original drops were the host
  VPN dying under tool concurrency, not a key conflict.
