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
# per-machine config instead). Write AMATERASU_IMPORT_ROOT into this
# checkout's .claude/settings.local.json `env` block, preserving whatever
# else is already in that file (permissions, enabledMcpjsonServers, …).
#
# PROVEN LIVE (2026-10-24, `claude mcp list` against this exact checkout):
# this `env` block alone is NOT enough — with it written and nothing
# exported in the shell, every python MCP server still showed
# "Missing environment variables: AMATERASU_IMPORT_ROOT" / CONNECTION_CLOSED.
# The same check with the var `export`ed in the invoking shell connected
# all of them. So: this write is still worth doing (it is the right home
# per the controller's ruling, and may be honored by some session paths
# this check doesn't cover), but it is NOT a substitute for the operator
# step below -- do not treat a passing write as proof of a reachable MCP
# child.
python3 - "$PLUGIN_DIR" <<'PYEOF'
import json
import sys
from pathlib import Path

plugin_dir = Path(sys.argv[1])
settings_path = plugin_dir / ".claude" / "settings.local.json"
settings_path.parent.mkdir(parents=True, exist_ok=True)

try:
    data = json.loads(settings_path.read_text(encoding="utf-8")) if settings_path.exists() else {}
except (OSError, json.JSONDecodeError):
    data = {}
if not isinstance(data, dict):
    data = {}

env = data.get("env")
if not isinstance(env, dict):
    env = {}
env["AMATERASU_IMPORT_ROOT"] = str(plugin_dir.parent)
data["env"] = env

settings_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
print(f">> wrote AMATERASU_IMPORT_ROOT into {settings_path}")
PYEOF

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

AMATERASU_IMPORT_ROOT, which .mcp.json's python servers need to resolve
\${AMATERASU_IMPORT_ROOT}, was also written into
${PLUGIN_DIR}/.claude/settings.local.json's env block — but that alone was
NOT enough to connect them in a live check ('claude mcp list' still showed
every python server CONNECTION_CLOSED with it as the only source). The
step that is proven to work: export it in the shell that starts Claude Code
(e.g. in your shell profile, or right before launching):

    export AMATERASU_IMPORT_ROOT="${REPO_ROOT}"

Then relaunch Claude Code from that shell and re-check with 'claude mcp list'.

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
