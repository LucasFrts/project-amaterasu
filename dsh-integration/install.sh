#!/usr/bin/env bash
# Install the durable amaterasu tool package into the DeepSeek Harness profile's
# node_modules so the `amaterasu` agent preset resolves the row
# (`- id: tool-amaterasu / name: 'dsh-tool-amaterasu'`).
#
# The preset loader resolves package names from `$DSH_HOME/profiles/node_modules`
# (a symlink farm over the DSH checkout). This COPIES the package there; its
# bare `@deepseek-ai/*` imports then resolve through the sibling symlinks.
#
# Usage: ./dsh-integration/install.sh [profile_node_modules_dir]
#   default: $DSH_HOME/profiles/node_modules
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PKG_SRC="$HERE/package/dsh-tool-amaterasu"
NM="${1:-${DSH_HOME:-$HOME/.dsh}/profiles/node_modules}"

DST="$NM/dsh-tool-amaterasu"
rm -rf "$DST"
mkdir -p "$NM"
cp -R "$PKG_SRC" "$DST"
echo "Installed dsh-tool-amaterasu -> $DST"
echo
echo "Ensure the row is present in ~/.dsh/.agent-presets/amaterasu/agent.cordis.yml:"
echo "  - id: tool-amaterasu"
echo "    name: 'dsh-tool-amaterasu'"
