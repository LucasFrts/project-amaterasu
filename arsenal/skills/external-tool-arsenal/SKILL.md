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

`tools/external_arsenal.sh` knows about ~50 tools across:

- **Recon** — subfinder, amass, assetfinder, bbot, theHarvester, dnsrecon, massdns, puredns, shuffledns, knockpy
- **Probing** — httpx, dnsx, naabu, smap, aquatone, eyewitness
- **Crawling** — katana, gau, waybackurls, waymore, hakrawler, gospider, cariddi
- **Fuzzing** — ffuf, feroxbuster, gobuster, arjun, x8
- **Scanning** — nuclei, dalfox, xsstrike, ghauri, sqlmap, fuxploider, log4j-scan, linkfinder
- **Secrets** — trufflehog, noseyparker, gitleaks, shhgit, git-hound
- **Cloud** — s3scanner, cloud_enum, cloudfail, scoutsuite
- **Takeover** — dnsreaper, subjack
- **Bypass** — byp4xx, whatwaf, unwaf
- **JWT/auth** — jwt_tool
- **Scope** — bbscope
- **Mobile** — mobsf, apkleaks, objection, jadx
- **OSINT** — maigret, pywhat, sublert
- **Misc** — gf, qsreplace, anew, interactsh-client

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
