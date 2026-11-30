#!/usr/bin/env bash
# Prepare amaterasu for use as a Claude Code plugin: assemble the layout, then
# print the `/plugin marketplace add` commands to run inside Claude Code.
# Usage: ./amaterasu/install.sh [--dry-run] [--with-egress] [--with-images]
#   --with-egress  also bring up the containerized egress/VPN layer (REQUIRED
#                  before hunting — the host runs no VPN; see docs/egress-bringup.md)
#   --with-images  ensure the container images exist: pull amaterasu-base +
#                  amaterasu-arsenal from GHCR (tag from arsenal/docker/versions.env),
#                  else build them from the tracked recipe. Makes a clean clone
#                  self-sufficient in one command.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PLUGIN_DIR="${REPO_ROOT}/amaterasu"
cd "$REPO_ROOT"

WITH_EGRESS=0
WITH_IMAGES=0
for arg in "$@"; do
    case "$arg" in
        --dry-run)
            echo "[dry-run] would assemble the plugin layout under ${PLUGIN_DIR}"
            echo "[dry-run] then register it via the Claude Code commands below."
            exit 0 ;;
        --with-egress) WITH_EGRESS=1 ;;
        --with-images) WITH_IMAGES=1 ;;
    esac
done

python3 -m amaterasu.plugin.assemble

# Stage 5 D9/F15 (2026-10-24-mcp-import-rooting.md, 2026-10-31 round 2):
# .mcp.json's python servers no longer need AMATERASU_IMPORT_ROOT exported
# anywhere. They route through agent/mcp/launch.py, which derives the
# import root from its OWN file location (same shape as
# rooting.import_root()) -- no env var, no settings.local.json write, no
# operator shell step. The history below (a settings.local.json write that
# round-1 review killed, then an operator-exported-var step that was the
# only thing proven to work at the time) is kept only as the paper trail
# for why this installer does neither any more.

if [ "$WITH_IMAGES" = "1" ]; then
    echo ""
    echo ">> ensuring container images (pull from GHCR, else build the recipe)"
    # shellcheck source=/dev/null
    [ -f "${PLUGIN_DIR}/arsenal/docker/versions.env" ] && source "${PLUGIN_DIR}/arsenal/docker/versions.env"
    NS="${AMATERASU_GHCR_NAMESPACE:-ghcr.io/lucasfrts}"
    TAG="${AMATERASU_IMAGE_TAG:-latest}"
    # base: pull-and-retag, else build from the tracked recipe (only if absent).
    if docker pull "${NS}/amaterasu-base:${TAG}" 2>/dev/null; then
        docker tag "${NS}/amaterasu-base:${TAG}" amaterasu-base:latest
    elif ! docker image inspect amaterasu-base:latest >/dev/null 2>&1; then
        echo "   base not on GHCR and not local -> building arsenal/docker/base/"
        docker build -t amaterasu-base:latest "${PLUGIN_DIR}/arsenal/docker/base/"
    fi
    # arsenal: pull-and-retag, else build on the base above.
    if docker pull "${NS}/amaterasu-arsenal:${TAG}" 2>/dev/null; then
        docker tag "${NS}/amaterasu-arsenal:${TAG}" amaterasu-arsenal:latest
    else
        docker compose -f "${PLUGIN_DIR}/arsenal/docker/docker-compose.yml" build
    fi
fi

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

Populate the local RAG knowledge base (grounds every hunt decision) once per
clean install -- extracts the versioned corpus bundle shipped IN this repo
(offline, no network) and embeds it locally with the pinned model:

    python3 -m amaterasu.rag.build fetch --ingest

(Skip if rag/index is already populated. 'fetch' alone extracts without
embedding; add --ingest to build the vector index in one step.)

No AMATERASU_IMPORT_ROOT export is needed any more -- .mcp.json's python
servers (rag/arsenal/replay/memory) route through agent/mcp/launch.py,
which roots itself from its own file location. Nothing to set, nothing to
re-check with 'claude mcp list' beyond the servers simply connecting.

NOTE: 'mcp__arsenal__*' / 'mcp__replay__*' tool calls still fail-closed in
an interactive session on AMATERASU_SCOPE_FILE (every call denied,
scope_ok=False, when unset) and AMATERASU_APEX_DIR (replay falls back to an
empty, deny-all scope gate) — both are set today only by the autonomous
orchestrator/CLI paths, never by an interactive session, so those two tools
stay scope-denied for every call in that flow. That gap is unrelated to
import rooting and is unchanged by this fix.

=============================================================================
REQUIRED BEFORE HUNTING — egress/VPN layer (the host runs NO VPN; this layer
is the ONLY thing hiding your real IP). See docs/egress-bringup.md.

  1. cp ${PLUGIN_DIR}/.env.example ${PLUGIN_DIR}/.env  and fill in:
       PROTONVPN_WIREGUARD_PRIVATE_KEY  (~44-char WireGuard key; powers the
         --egress direct tier + raw-SYN scanner. Optional: omit and only the
         proxy tier works, fail-closed — never a bare-IP leak.)
       DEEPSEEK_API_KEY                 (or your provider — needed to hunt)
  2. Build the base + arsenal images (base: pull from GHCR, or build the recipe):
       docker build -t amaterasu-base:latest ${PLUGIN_DIR}/arsenal/docker/base/
       docker compose -f ${PLUGIN_DIR}/arsenal/docker/docker-compose.yml build
  3. Bring it up + refresh the VPNGate pool:
       ${PLUGIN_DIR}/arsenal/docker/egress-up.sh
       (or re-run this installer with --with-egress)
  4. LEAK TEST before every engagement (docs/egress-bringup.md §4) — the bypass
     check MUST fail-closed. If it returns any IP, STOP: the seal is broken.
=============================================================================
EOF
