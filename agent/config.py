"""Constants for the amaterasu agent orchestrator."""
from __future__ import annotations

from pathlib import Path

# All package paths resolve relative to this file (cwd-independent) and stay
# inside amaterasu/ — never reach into sibling checkouts that can move/disappear.
_PKG = Path(__file__).resolve().parent.parent          # amaterasu/

TARGETS_DIR = _PKG / "targets"
# Specialized agent personas (role .md) + A2 hunting skills, injected into the
# prompt so each dispatched agent gets its persona + the matching skill context.
ROLES_DIR = _PKG / "agent" / "roles"
SKILLS_DIR = _PKG / "arsenal" / "skills"
SKILL_BUDGET_CHARS = 6000          # cap inline skill text to bound prompt size
PHASES = ["recon", "fingerprint", "rank", "triage", "hunt", "validate", "report"]
SPECIALIZED_PER_HOST = 3        # Top-N suspected classes hunted per host
TRIAGE_MAX_TURNS = 8            # fast triage agent — low turn budget
DEFAULT_MODEL = "claude-sonnet-4-6"
DEFAULT_PROVIDER = "claude-code"
MAX_HUNTS = 8
HUNT_TIMEOUT = 600
# Vendored under amaterasu/dependencies/ so scope checking has no external dep.
SCOPE_CHECKER = _PKG / "dependencies" / "scope_checker.py"
