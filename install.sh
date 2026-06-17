#!/usr/bin/env bash
# Prepare amaterasu for use as a Claude Code plugin: assemble the layout, then
# print the `/plugin marketplace add` commands to run inside Claude Code.
# Usage: ./amaterasu/install.sh [--dry-run]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PLUGIN_DIR="${REPO_ROOT}/amaterasu"
cd "$REPO_ROOT"

if [ "${1:-}" = "--dry-run" ]; then
    echo "[dry-run] would assemble the plugin layout under ${PLUGIN_DIR}"
    echo "[dry-run] then register it via the Claude Code commands below."
    exit 0
fi

python3 -m amaterasu.plugin.assemble

cat <<EOF

amaterasu plugin layout assembled under ${PLUGIN_DIR}.

Claude Code installs plugins through its marketplace registry, not a raw
symlink. In Claude Code, run:

    /plugin marketplace add ${PLUGIN_DIR}
    /plugin install amaterasu@amaterasu

Then restart Claude Code. The 55 skills auto-load by topic; /amaterasu-hunt,
/amaterasu-recon, /amaterasu-validate become available.
EOF
