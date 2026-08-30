#!/usr/bin/env bash
# Prepare amaterasu for use as a Claude Code plugin: assemble the layout, then
# print the `/plugin marketplace add` commands to run inside Claude Code.
# Usage: ./amaterasu/install.sh [--dry-run] [--with-egress]
#   --with-egress  also bring up the containerized egress/VPN layer (REQUIRED
#                  before hunting — the host runs no VPN; see docs/egress-bringup.md)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PLUGIN_DIR="${REPO_ROOT}/amaterasu"
cd "$REPO_ROOT"

WITH_EGRESS=0
for arg in "$@"; do
    case "$arg" in
        --dry-run)
            echo "[dry-run] would assemble the plugin layout under ${PLUGIN_DIR}"
            echo "[dry-run] then register it via the Claude Code commands below."
            exit 0 ;;
        --with-egress) WITH_EGRESS=1 ;;
    esac
done

python3 -m amaterasu.plugin.assemble

if [ "$WITH_EGRESS" = "1" ]; then
    echo ""
    echo ">> bringing up the egress/VPN layer (docs/egress-bringup.md)"
    "${PLUGIN_DIR}/arsenal/docker/egress-up.sh"
fi

cat <<EOF

amaterasu plugin layout assembled under ${PLUGIN_DIR}.

Claude Code installs plugins through its marketplace registry, not a raw
symlink. In Claude Code, run:

    /plugin marketplace add ${PLUGIN_DIR}
    /plugin install amaterasu@amaterasu

Then restart Claude Code. The 74 skills auto-load by topic; /amaterasu-hunt,
/amaterasu-recon, /amaterasu-validate become available, and the 8 MCP
servers (rag/hackerone/burp/arsenal/replay/memory/chrome/capabilities) are
wired via .mcp.json at the plugin root.

=============================================================================
REQUIRED BEFORE HUNTING — egress/VPN layer (the host runs NO VPN; this layer
is the ONLY thing hiding your real IP). See docs/egress-bringup.md.

  1. cp ${PLUGIN_DIR}/.env.example ${PLUGIN_DIR}/.env  and fill in:
       PROTONVPN_WIREGUARD_PRIVATE_KEY  (~44-char WireGuard key; powers the
         --egress direct tier + raw-SYN scanner. Optional: omit and only the
         proxy tier works, fail-closed — never a bare-IP leak.)
       DEEPSEEK_API_KEY                 (or your provider — needed to hunt)
  2. Build the arsenal image (needs base bugbounty-toolkit:latest):
       docker compose -f ${PLUGIN_DIR}/arsenal/docker/docker-compose.yml build
  3. Bring it up + refresh the VPNGate pool:
       ${PLUGIN_DIR}/arsenal/docker/egress-up.sh
       (or re-run this installer with --with-egress)
  4. LEAK TEST before every engagement (docs/egress-bringup.md §4) — the bypass
     check MUST fail-closed. If it returns any IP, STOP: the seal is broken.
=============================================================================
EOF
