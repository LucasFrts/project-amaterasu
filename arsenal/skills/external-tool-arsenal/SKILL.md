---
name: external-tool-arsenal
description: "Show which external bug-bounty tools are installed on this machine and print install hints for the missing ones. Curated from high-signal repos. Use to bootstrap a fresh box or audit which optional capabilities are wired in. Usage: /arsenal | /arsenal <tool-name>"
capability_id: external-tool-arsenal
doc_id: external-tool-arsenal
category: utility
vuln_class: null
impact_tier: 2
decision: merge
canonical: cbb/arsenal
sources:
  - cbb/arsenal
  - tooling/XSStrike
  - tooling/BugBountyToolkit
  - tooling/bugbounty-docker
tags: []
---
# /arsenal

Inspect the external tool inventory used by this plugin.

## Usage

```
/arsenal                       # full status table (installed vs missing)
/arsenal nuclei                # show install hint for a single tool
```

## What it covers

The live tool registry is `arsenal/tools.yaml` (39 curated, single-shot,
target-runnable tools). Inspect it from the import root:

```
python3 -m amaterasu.arsenal.runner list      # full catalog (name, engine, safety)
python3 -m amaterasu.arsenal.runner doctor    # which tools are present in the container
python3 -m amaterasu.arsenal.runner run <tool> --target <url> --egress <tier>
```

Tools declare an `engine`:

- **kali** — binary on PATH in the Kali base image (subfinder, httpx, dnsx,
  naabu, katana, gau, nuclei, dalfox, ffuf, arjun, sqlmap, leaklens, …).
- **extra** — added by the overlay image (XSStrike, Metasploit).
- **cbb-script** — Python/stdlib orchestrators in `amaterasu/dependencies/`, run
  via the runner. Includes the clean-room probes: `response-differ`
  (baseline-vs-variant verdict), `sspp-probe` (server-side prototype pollution),
  `cspt-finder` (client-side path-traversal sinks), `origin-ip-unmask` (CDN
  origin-IP ranking). Each probe is also pointed to from its home hunt skill.

`runner list` / `doctor` are the single source of truth — not any hand-kept list.

## REQUIRED: egress/VPN layer before running any tool

The host runs **no VPN**. Every arsenal tool routes through the containerized
egress layer, which is the only thing hiding the real IP. Set this up before
hunting (full prereqs + leak test in `docs/egress-bringup.md`):

- `.env` (repo root) with `PROTONVPN_WIREGUARD_PRIVATE_KEY` (~44-char WireGuard
  key) — powers `--egress direct` (trusted PoC) + the raw-SYN scanner. Optional:
  omit it and only the `proxy` tier works (fail-closed, never a bare-IP leak).
- Bring up the mesh with `./arsenal/docker/egress-up.sh` (NOT a bare
  `docker compose up` — it wires the repo-root `.env` and refreshes the relay pool).
- Run the leak test (`docs/egress-bringup.md` §4) before every engagement; the
  bypass check MUST fail-closed.

Egress tiers per run: `--egress proxy` (rotated VPNGate, recon), `--egress direct`
(ProtonVPN, trusted PoC), `--egress off` (bare real IP — debug only, confirm-gated).

## Sourcing the helper

Other scripts source `external_arsenal.sh` to gate optional code paths:

```bash
. "$(dirname "$0")/external_arsenal.sh"
if _have nuclei; then nuclei -l hosts.txt -severity high; fi
```

Use `_have <tool>` rather than `command -v` so the install-hint table stays the
single source of truth for what is and isn't wired in.
