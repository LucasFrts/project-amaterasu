#!/usr/bin/env bash
# External tool installs for amaterasu.
# NOTE: this file did not exist prior to the agent-browser spike (task 1 of
# docs/superpowers/plans/2026-07-08-agent-browser-driver-swap.md); it was
# created here per that task's brief, which instructs "add near the other
# tool installs in install_tools.sh" — there were none yet in this repo.
set -euo pipefail

# agent-browser (browser driver — see docs/superpowers/specs/2026-07-08-*)
if ! command -v agent-browser >/dev/null 2>&1; then
  echo "[*] installing agent-browser"
  npm install -g agent-browser && agent-browser install
else
  echo "[=] agent-browser present: $(agent-browser --version)"
fi
