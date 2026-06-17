"""Constants for the amaterasu agent orchestrator."""
from __future__ import annotations

from pathlib import Path

TARGETS_DIR = Path("targets")
PHASES = ["recon", "rank", "analyst", "hunt", "validate", "report"]
DEFAULT_MODEL = "claude-sonnet-4-6"
DEFAULT_PROVIDER = "claude-code"
MAX_HUNTS = 8
HUNT_TIMEOUT = 600
SCOPE_CHECKER = Path("claude-bug-bounty/tools/scope_checker.py")
