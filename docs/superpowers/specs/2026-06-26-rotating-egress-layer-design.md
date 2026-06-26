# Rotating Egress Layer — Design

> **Status:** design / spec. Supersedes the egress-availability portion of
> `2026-06-18-amaterasu-vpn-resilient-streaming-pipeline-design.md`. That plan's
> queue/streaming/transcript machinery is **abandoned** (see §9); only its
> `check_connectivity` healthcheck + honest-fail-state ideas are carried forward.

## Problem

amaterasu runs its offensive arsenal through a **host-level OS VPN**
(`arsenal/docker/docker-compose.yml` uses `network_mode: host`, so every tool —
subfinder, httpx, nuclei, nmap, masscan — egresses through the host tunnel). A
free OS-level VPN under high tool concurrency overloads its state table, the
tunnel drops, and two failures follow:

1. **Availability** — the orchestrator goes blind; the run hangs or dies.
2. **IP safety** — with no killswitch, a dropped tunnel leaks the operator's real
   IP straight to the target.

Two further gaps the host VPN never addressed:

3. **No IP rotation** — a single egress IP collects rate-limits and blocks.
4. **OS-VPN coupling** — the whole pipeline depends on one fragile tunnel pinned
   to the host networking stack.

This design moves egress off the host and into a **containerized, killswitched,
rotating egress layer** — Gemini's "ephemeral containerized infrastructure"
approach (#2), built with mature tooling (gluetun + HAProxy), reusing existing
free VPN accounts.

### Critical assumption: the host runs NO VPN

Both ProtonVPN and VPNGate are now managed **entirely by the application** (inside
containers). The host machine runs no VPN at all. Consequence: there is **no
safety net underneath the egress layer** — any traffic that escapes the proxy/
tunnel egresses with the operator's **bare real IP**. This makes fail-closed
behavior non-negotiable: every leak path must be sealed by construction, not by
hope that a tool honors `HTTP_PROXY`. See §8.

## Goals

- Survive a tunnel drop without dropping the run (availability).
- Fail **closed** — never leak the real IP, ever (IP safety).
- Provide concurrent IP rotation for high-volume recon (rotation).
- Take the VPN dependency off the host entirely (decouple OS-VPN).
- Keep it **opt-in per engagement** — rotation via untrusted relays can violate a
  program's ToS, so it is never a blind default.

## Non-Goals

- No serverless / cloud-function recon (Gemini #3/#4) — keeps recon in-house.
- No commercial proxy subscription — free sources only.
- No change to the scope gate, ROE prefix, or post-PoC scope audit — those three
  deterministic safety layers stay exactly as they are.
- No revival of the abandoned queue/streaming pipeline (§9).

---

## Architecture

```
                         ┌─ egress-1 (gluetun + VPNGate relay A, FIREWALL=on) ─┐
arsenal ──proxychains──▶ HAProxy ─┼─ egress-2 (gluetun + VPNGate relay B, FIREWALL=on) ─┼─▶ target
 (HTTP / TCP-connect)   :8888 RR  └─ egress-N (gluetun + VPNGate relay C, FIREWALL=on) ─┘
                         (tcp-check auto-ejects a dead relay)

arsenal-scan ──netns──▶ proton-egress (gluetun + ProtonVPN, FIREWALL=on, NET_RAW) ──▶ target
 (masscan / SYN, and
  --egress direct PoC)
```

### Egress tiers (`--egress` selector)

| Mode | Tunnel | Use | Rotation | Trust |
|---|---|---|---|---|
| `proxy` | VPNGate pool + HAProxy | high-volume recon | concurrent | **untrusted** |
| `direct` | ProtonVPN (gluetun, creds from `.env`) | PoC / credential traffic | none | **trusted** |
| `off` | none — **BARE REAL IP** | debugging only, never against a target | — | **none** |

**`off` is dangerous now.** With no host VPN, `off` egresses the operator's real
IP raw. It is a debugging escape hatch only and must refuse to run against an
in-scope target without an explicit `--i-know-this-leaks` style confirmation (final
flag name decided in the plan). It is never a silent fallback — a failed `proxy`/
`direct` tunnel fails closed (§8), it does **not** degrade to `off`.

Default is `direct` when ProtonVPN creds are present, else `off`. `proxy` is
always an explicit opt-in. The trust boundary is load-bearing: VPNGate relays are
volunteer-run exit nodes (MITM-capable), acceptable for outbound recon under a
killswitch but **never** for traffic carrying a PoC payload or credential. The
operator selects `--egress direct` for hunt/exploit work; `proxy` for recon
volume.

### Component map

| Component | New/changed | Responsibility |
|---|---|---|
| `vpngate_fetch.py` | **new** | Pull the public VPNGate CSV, filter by country/score/uptime, emit N `.ovpn` configs. Idempotent; re-run refreshes the pool as relays die. |
| `egress-N` (gluetun) | **new** (compose) | One VPNGate relay each, `FIREWALL=on` killswitch, built-in HTTP proxy (`HTTPPROXY=on`, :8888), control-server API on. |
| `proton-egress` (gluetun) | **new** (compose) | ProtonVPN tunnel from `.env` creds. Serves **two** roles: the `direct` trusted tier **and** the dedicated non-rotated masscan/SYN tunnel. `NET_RAW`/`NET_ADMIN`. |
| `haproxy` | **new** (compose) | TCP round-robin frontend `127.0.0.1:8888` over the N gluetun proxies; `tcp-check` health → auto-eject dead relay (zero-downtime availability). |
| `arsenal` | **changed** | Drops `network_mode: host`. Gains `HTTP_PROXY`/`HTTPS_PROXY=http://haproxy:8888`. |
| `arsenal-scan` | **new** (compose) | Scanner context with `network_mode: container:proton-egress` so masscan/SYN raw packets ride the tunnel. |
| `arsenal/runner.py` | **changed** | Per-tool egress wrapper (§5) + `--egress` plumb-through. |
| `agent/orchestrator.py` | **changed** | Reuse `check_connectivity` repointed at the HAProxy endpoint + honest fail state (§6). |

---

## §2 — VPNGate pool fetcher

`vpngate_fetch.py` (location: `dependencies/` alongside other runtime tool
scripts, or `arsenal/` — final placement decided in the plan):

- Fetches `https://www.vpngate.net/api/iphone/` (public CSV of relays).
- Parses rows; filters by: country allowlist, min score, min uptime, OpenVPN
  support. Decodes the base64 `OpenVPN_ConfigData_Base64` column to `.ovpn`.
- Writes the top N configs to a pool dir (gitignored). Idempotent — re-running
  replaces the set, which is how the pool "refreshes" as relays die.
- **Tested offline** against a CSV fixture; no network in unit tests.

Each `egress-N` gluetun container mounts one `.ovpn`, runs `VPN_TYPE=openvpn`,
`FIREWALL=on`, `HTTPPROXY=on`. SOCKS5 is **not** required — gluetun's built-in
HTTP proxy does CONNECT (covers HTTP + arbitrary TCP via proxychains `http`
type). A `gost` SOCKS5 sidecar is added **only if** a specific tool can't use an
HTTP-CONNECT proxy (deferred until a tool actually needs it — YAGNI).

## §3 — HAProxy balancer

- `frontend` TCP `127.0.0.1:8888`, `backend` round-robin over the N gluetun
  HTTP-proxy ports.
- `tcp-check` per backend; a relay whose tunnel dropped fails the check and is
  ejected from rotation until it recovers — this is the **availability**
  guarantee: one dead relay never stalls the run.
- Config generated from the live pool by `vpngate_fetch.py` (or a sibling
  helper) so backend count tracks the pool.

## §4 — Dedicated masscan / SYN tunnel

masscan and `naabu -s s` send raw SYN packets that **cannot** traverse an
HTTP/SOCKS proxy. The `arsenal-scan` context joins `proton-egress`'s network
namespace (`network_mode: container:proton-egress`), so raw packets ride the
ProtonVPN WireGuard tunnel directly, killswitch-protected, **not rotated**. Port
scanning trades rotation for working SYN — an explicit, documented tradeoff.
`naabu` default (connect mode) still goes through the rotated proxy pool like any
other TCP tool.

## §5 — Arsenal / runner wiring

`arsenal/docker/docker-compose.yml`:
- `arsenal`: remove `network_mode: host`; add `HTTP_PROXY`/`HTTPS_PROXY`/
  `ALL_PROXY` pointing at `http://haproxy:8888`. `NET_RAW`/`NET_ADMIN` move to the
  egress containers (gluetun needs them; arsenal no longer does).
- Add `egress-N`, `proton-egress`, `haproxy`, `arsenal-scan` services.

`arsenal/runner.py`:
- An **egress wrapper** keyed by `--egress` mode and tool class:
  - HTTP-capable tools (httpx, nuclei, curl, …) inherit `HTTP_PROXY` env — no
    wrap needed.
  - TCP tools that ignore proxy env are wrapped with `proxychains4 -f <conf>`
    pointing at HAProxy.
  - masscan / SYN scans are routed to the `arsenal-scan` context (the
    `proton-egress` netns).
  - `--egress direct` routes everything through `proton-egress`; `--egress off`
    is today's behavior (no wrapping).
- The wrapper is a pure function (tool spec + mode → final argv/env) so it is
  **unit-tested offline** with no container/network.

## §6 — Orchestrator: carried-forward resilience

From the abandoned streaming plan, **only** these survive:
- `check_connectivity(host, timeout)` healthcheck — repointed to probe the
  **active egress endpoint** (HAProxy for `proxy`, the proton tunnel for
  `direct`) instead of a bare host ping.
- **Honest fail state** — when the egress endpoint is unreachable and won't
  recover within the retry budget, the affected job is marked
  `fingerprint_failed` (durable, queryable state in `state.json`) rather than
  silently skipped, hung, or — critically — allowed to fall back to a leaking
  direct connection. Fail closed.

The fingerprint phase stays a **parallel sweep** (today's behavior). No queues,
no producer/consumer threads, no per-host phase streaming, no transcript writer —
those are dropped (§9). The only orchestrator change is: gate on connectivity
before dispatch, and emit honest fail state on egress loss.

## §7 — Configuration & secrets

`.env` (gitignored, same pattern as `DEEPSEEK_API_KEY`):
```
# ProtonVPN — powers --egress direct (trusted tier) and the masscan/SYN tunnel.
PROTONVPN_WIREGUARD_PRIVATE_KEY=...        # WireGuard (preferred)
# or OpenVPN:
# OPENVPN_USER=...
# OPENVPN_PASSWORD=...
```
Documented in `.env.example`. `proton-egress` reads these directly via gluetun's
env interface. No secret is ever committed; absence of ProtonVPN creds simply
disables the `direct` tier (falls back to `off`).

## §8 — Safety

> Host has no VPN (§ "Critical assumption"). The protections below are the
> **only** thing between a tool and the operator's bare IP. They must hold by
> construction.

- **Killswitch fail-closed** on every egress container (`FIREWALL=on`) — a dropped
  tunnel blocks all egress instead of leaking. This is the IP-safety guarantee
  and it is enforced by gluetun's firewall, not by application logic.
- **Arsenal default-deny egress** — the main `arsenal` container gets a
  default-DROP egress firewall that permits outbound **only** to the `haproxy`
  backend (and the `proton-egress` for `direct`). A tool that ignores
  `HTTP_PROXY` therefore cannot reach the target at all — it fails loud instead of
  leaking the bare IP. This seals the "tool bypasses the proxy wrapper" leak path
  that the host VPN used to (accidentally) cover. The `arsenal-scan` context is
  already sealed by living in `proton-egress`'s killswitched netns.
- **Runner wrapper fails closed** — the egress wrapper (§5) is **default-deny**:
  a tool not explicitly mapped to an egress path is **blocked**, not run direct.
  Adding a new tool without an egress mapping fails safe.
- **Pre-run egress assertion** — before dispatching any tool against a target,
  assert the selected egress endpoint is up AND that its public IP is **not** the
  operator's known real IP (a positive leak check, not just "is something
  listening"). Failure → honest fail state (§6), never a direct fallback.
- **Bootstrap leak window** — document that bringing `arsenal` up before the
  egress containers/firewall are ready is a leak window; compose `depends_on`
  with healthchecks gates arsenal start on egress readiness.
- **Trust boundary** — `proxy` (VPNGate) is recon-only; PoC/credential traffic
  uses `direct` (ProtonVPN). Documented prominently; `--egress` defaults never
  silently route sensitive traffic over untrusted relays.
- **ToS opt-in** — `proxy` is always explicit. README/docs note that rotating
  third-party relays may violate a program's rules and is the operator's call per
  engagement.
- **Unchanged** — the pre-dispatch scope gate, the ROE prompt prefix, and the
  post-PoC scope audit are untouched. This design adds an egress layer beneath
  them; it does not alter what is in scope or what gets promoted to a finding.

## §9 — What is abandoned from the 2026-06-18 streaming plan

Explicitly **not** built (operator decision — wrong shape for this system):
- triage_queue / hunt_queue and the producer/consumer threads
- batched fingerprint producer
- per-host phase telemetry (`Subdomain.set_phase`)
- per-call transcript writer
- `TRIAGE_SONNET_CAP` → threshold refactor (out of scope here)

Carried forward: `check_connectivity` + honest fail state only (§6).

## §10 — Testing

All offline / deterministic, matching existing test conventions (`tmp_path`,
fakes, no real subprocess/network):
- `vpngate_fetch` CSV parser + filter against a fixture; base64 decode → `.ovpn`.
- runner egress wrapper: mode × tool-class → expected argv/env (pure function).
- repointed `check_connectivity` with an injected fake endpoint; honest-fail-state
  emission on simulated egress loss.
- compose lint (`docker compose config`) for the new services in CI if available.

## Open questions for the plan

- Final home of `vpngate_fetch.py` (`dependencies/` vs `arsenal/`).
- Default `N` for the VPNGate pool size and the country allowlist.
- Whether HAProxy config is generated by `vpngate_fetch.py` or a sibling helper.
- proxychains conf generation: static file vs runner-generated from the live pool.
