# amaterasu local-target capability — design (Option A)

**Date:** 2026-07-13
**Status:** approved-for-planning (approach chosen by user; pending spec review)
**Enables:** the eval harness's Tier B baseline (hunt OWASP Juice Shop at
`http://localhost:3000`); durable capability to hunt any loopback/HTTP/nonstandard-
port asset.

## Problem

The deterministic pipeline assumes every target is an **internet HTTPS host on
default ports, reached through the sandboxed arsenal container**. Three hardcoded
assumptions block hunting a host-local app (found via the eval live smoke):

1. **Scheme/port** — `agent/fingerprint.py:128` and `agent/recon.py:107,145`
   build `"https://" + host`. Juice Shop is HTTP on 3000.
2. **Container exec** — `arsenal/egress/wrapper.py:plan_egress(mode="off")` returns
   `EgressPlan(main_container, …)`, so tools run `docker exec <kali>`; inside that
   container `localhost` is the container, not the host.
3. (Consequence) the hunt phase's Chrome/Burp run on the **host**, a different
   network view than recon-in-container.

Verified facts this design relies on: all recon tools (httpx, nuclei, katana,
ffuf, gau, subfinder) are on the **host PATH**; loopback traffic never leaves the
host (so `--egress off` cannot leak); `ScopeChecker` accepts `localhost` and strips
ports.

## Goal

Two mechanisms, both **default-preserving** (zero behavior change for existing
internet targets):

### M1 — target base URL (scheme + port)

A single run-level override `--target-base <url>` (e.g. `http://localhost:3000`).
When set, the deterministic phases build the tool target from it instead of
`https://<host>`. A resolver centralizes the choice:

```
def target_url(host: str, *, base: str | None) -> str:
    return base if base else "https://" + host
```

- Replace the three hardcoded `"https://" + host` sites (recon fetch, recon gate
  check stays scheme-agnostic, fingerprint) with `target_url(host, base=...)`.
- Persist the base on the apex/subdomain state record so the hunt/validate phases
  and the seeded agent prompt use the real URL (never assume https).
- YAGNI: one global override (the eval is single-host), not a per-host map.

### M2 — loopback host-exec

When the tool target is **loopback** (`localhost`/`*.localhost`/`127.0.0.0/8`/`::1`),
the runner executes on the **host** (plain `subprocess`, no `docker exec`), because
(a) inside the container `localhost` ≠ host, (b) loopback never leaves the host so
no egress/VPN is needed, (c) the tools are on the host PATH. Reuse the
`_is_loopback_target` helper already added (B2).

- `plan_egress` (or the exec selection): loopback target → host-exec plan.
- The runner's exec path runs `parts` directly on the host when the plan says host.
- The existing loopback egress-off exemption (B2) already lets the refusal pass.

## Safety (unchanged invariants)

- Loopback-only: both mechanisms trigger ONLY for loopback targets / an explicit
  `--target-base`. Every existing internet target still goes container + `https://`
  + egress gate. Tests must prove an external target is unaffected.
- Scope gate still enforced (M1 changes the URL, not the allow-check; M2 changes
  where the process runs, not whether scope passes).
- No new bare-IP leak surface: host-exec is gated on loopback, which cannot leak
  the public IP.

## Scope (v1) / non-goals

- Only what the eval needs: `recon, fingerprint, triage, hunt` reaching
  `http://localhost:3000`. `auth_hunt`/`replay` deferred.
- No per-host base map, no multi-target, no HTTP-on-internet targets (loopback is
  the only host-exec trigger; a non-loopback `--target-base` still runs in-container
  and is out of v1 scope — reject or document).
- Hunt-phase seeding: pass the base URL into the agent's context so it hunts the
  right origin; do not re-architect the hunt agent.

## Success criteria

- With `--target-base http://localhost:3000` + scope `localhost`, a `--mock` run
  seeds localhost AND the deterministic phases target `http://localhost:3000`
  (assert in a test via the resolver + a runner host-exec unit test).
- A real `make eval` reaches Juice Shop, fingerprints it, and the hunt phase
  produces candidates → the oracle yields a nonzero scorecard.
- Full agent + arsenal suites stay green; no existing internet-target test changes
  behavior.
