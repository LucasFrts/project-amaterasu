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

# Per-phase model policy (cost-optimized). Opus (HEAVY) is never an auto phase
# model — it is reserved for the senior consult layer (see consult.py).
MODEL_CHEAP = "claude-haiku-4-5-20251001"
MODEL_MID   = "claude-sonnet-4-6"
MODEL_HEAVY = "claude-opus-4-8"

PHASE_MODELS  = {"triage": MODEL_MID, "validate": MODEL_MID, "report": MODEL_CHEAP}
HUNT_CONF_CUT = 0.6                       # suspected hunt: conf >= CUT -> MID else CHEAP
HUNT_MODEL_SEED  = MODEL_MID              # case 1: external seed_surface
HUNT_MODEL_NOSIG = MODEL_CHEAP            # case 3: root fallback, no signal


def model_for(phase: str, *, case: str | None = None, seed: dict | None = None) -> str:
    """Model id for a phase. For hunt, `case` selects the worklist branch
    ("seed" | "suspected" | "root"); `seed` confidence-tiers the "suspected" case."""
    if phase == "hunt":
        if case == "seed":
            return HUNT_MODEL_SEED
        if case == "root":
            return HUNT_MODEL_NOSIG
        conf = (seed or {}).get("confidence", 0)
        return MODEL_MID if conf >= HUNT_CONF_CUT else MODEL_CHEAP
    return PHASE_MODELS.get(phase, MODEL_MID)
