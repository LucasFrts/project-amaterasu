#!/usr/bin/env bash
# Install amaterasu as a Claude Code plugin: assemble the layout, then symlink
# the plugin dir into ~/.claude/plugins/. Usage: ./amaterasu/install.sh [--dry-run]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

DEST="${HOME}/.claude/plugins/amaterasu"
if [ "${1:-}" = "--dry-run" ]; then
    echo "[dry-run] would assemble the plugin layout and link ${REPO_ROOT}/amaterasu -> ${DEST}"
    exit 0
fi

python3 -m amaterasu.plugin.assemble

mkdir -p "$(dirname "$DEST")"
ln -sfn "${REPO_ROOT}/amaterasu" "$DEST"
echo "amaterasu plugin installed -> ${DEST}"
echo "Restart Claude Code; skills auto-load by topic, /amaterasu-hunt is available."
