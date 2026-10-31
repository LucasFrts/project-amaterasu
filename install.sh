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

# Interactive Claude Code sessions spawn every MCP server directly from
# .mcp.json with no chance for amaterasu's own code to export anything
# first (CLAUDE.md package rooting + Task 7 ruling 4: .mcp.json stays
# TRACKED, token-rooted source — the absolute value must live in untracked,
# per-machine config instead).
#
# A prior version of this step wrote AMATERASU_IMPORT_ROOT into this
# checkout's .claude/settings.local.json `env` block. Round-1 review
# (findings 1/3/4) killed that: on any read/parse failure of an existing
# hand-edited settings.local.json (a stray comment, a trailing comma, a
# momentarily unreadable file) the snippet silently fell back to `data = {}`
# and then unconditionally overwrote the file, wiping the operator's
# permissions allowlist/deny rules and enabledMcpjsonServers with no warning
# and exit 0. It was also PROVEN LIVE (2026-10-24, `claude mcp list` against
# this exact checkout) to be ineffective at its own stated purpose: with the
# env block written and nothing exported in the shell, every python MCP
# server still showed "Missing environment variables: AMATERASU_IMPORT_ROOT"
# / CONNECTION_CLOSED. Only exporting the var in the invoking shell connected
# them. A write that is both destructive and provably unnecessary is not
# worth keeping -- the operator step below (export in the shell that starts
# Claude Code) is the only step that is proven to work, so it is now the
# only step this installer takes.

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
/amaterasu-recon, /amaterasu-validate become available, and the 7 MCP
servers (rag/hackerone/burp/arsenal/replay/memory/chrome) are wired via
.mcp.json at the plugin root. 'capabilities' (agent/mcp/capabilities_mcp_server.py)
is deliberately NOT one of them -- see CLAUDE.md's Layout Notes for why.

AMATERASU_IMPORT_ROOT, which .mcp.json's python servers need to resolve
\${AMATERASU_IMPORT_ROOT}, is NOT written anywhere by this installer (a
settings.local.json write was tried and reverted — see the comment above
this block in install.sh). The one step proven to work ('claude mcp list'
against this exact checkout): export it in the shell that starts Claude Code
(e.g. in your shell profile, or right before launching):

    export AMATERASU_IMPORT_ROOT="${REPO_ROOT}"

Then relaunch Claude Code from that shell and re-check with 'claude mcp list'.

NOTE: that export alone does not unlock 'mcp__arsenal__*' / 'mcp__replay__*'
tool calls in an interactive session. Those two servers additionally
fail-closed on AMATERASU_SCOPE_FILE (every call denied, scope_ok=False, when
unset) and AMATERASU_APEX_DIR (replay falls back to an empty, deny-all scope
gate) — both are set today only by the autonomous orchestrator/CLI paths,
never by an interactive session, so those two tools stay scope-denied for
every call in that flow.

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
