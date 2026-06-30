"""Constants for the amaterasu agent orchestrator."""
from __future__ import annotations

import math
import os
from pathlib import Path

# All package paths resolve relative to this file (cwd-independent) and stay
# inside amaterasu/ — never reach into sibling checkouts that can move/disappear.
_PKG = Path(__file__).resolve().parent.parent          # amaterasu/

ENV_FILE = _PKG / ".env"


def load_env(path: Path = ENV_FILE) -> None:
    """Load `KEY=VALUE` lines from the repo-root `.env` into os.environ without
    overriding already-set vars. Zero-dependency (no python-dotenv); blank lines
    and `#` comments ignored, surrounding quotes stripped. Missing file is a
    no-op. Keeps secrets (DEEPSEEK_API_KEY) out of the shell profile and git."""
    try:
        text = path.read_text()
    except OSError:
        return
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        if key.startswith("export "):
            key = key[len("export "):].strip()
        val = val.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = val

TARGETS_DIR = _PKG / "targets"
# Specialized agent personas (role .md) + A2 hunting skills, injected into the
# prompt so each dispatched agent gets its persona + the matching skill context.
ROLES_DIR = _PKG / "agent" / "roles"
SKILLS_DIR = _PKG / "arsenal" / "skills"
SKILL_BUDGET_CHARS = 6000          # cap inline skill text to bound prompt size
PHASES = ["recon", "fingerprint", "triage", "cve_analyst", "hunt", "validate", "report"]
SPECIALIZED_PER_HOST = 3        # Top-N suspected classes hunted per host
TRIAGE_MAX_TURNS = 8            # fast triage agent — low turn budget
MAX_HUNTS = 8
HUNT_PER_HOST = 2               # unset --max-hunts: hunts allotted per live host
HUNT_BUDGET_CAP = 40            # …clamped here so a huge program can't run away
HUNT_TIMEOUT = 600
# Loop guard: break the worklist after this many consecutive no-progress hunt
# iterations (empty/error LLM result or no new candidate) — stops rate-limit spin
# and unproductive churn from silently burning tokens.
NO_PROGRESS_CAP = 5
# Vendored under amaterasu/dependencies/ so scope checking has no external dep.
SCOPE_CHECKER = _PKG / "dependencies" / "scope_checker.py"

# Per-phase model policy (cost-optimized). Opus (HEAVY) is never an auto phase
# model — it is reserved for the senior consult layer (see consult.py).
# DeepSeek V4 — OpenAI-compatible. Thinking is a per-request flag (default on),
# so cheap phases disable it explicitly. See thinking_for().
DS_FLASH = "deepseek-v4-flash"   # cheap: fast, thinking off
DS_PRO   = "deepseek-v4-pro"     # strong default

# Back-compat aliases (existing imports of MODEL_* keep working; values now DeepSeek).
MODEL_CHEAP = DS_FLASH
MODEL_MID   = DS_PRO
MODEL_HEAVY = DS_PRO   # heavy == pro + thinking(max); the id is the same as PRO

DEFAULT_MODEL = DS_PRO  # default LLM for phases not explicitly configured

DEFAULT_PROVIDER = "deepseek"

PHASE_MODELS  = {"triage": MODEL_CHEAP, "cve_analyst": MODEL_MID,
                 "validate": MODEL_MID, "report": MODEL_CHEAP}
TRIAGE_SONNET_CAP = 10           # triage: only the top-N hosts by deterministic-
                                  # signal confidence get sonnet; the rest get haiku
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


# Phases/cases that earn thinking mode, with effort. Everything else: disabled.
_THINK_HIGH = frozenset({"validate"})
_THINK_HUNT_CASES = frozenset({"impact"})   # staged: impact-class hunt leads


def thinking_for(phase: str, *, case: str | None = None, seed: dict | None = None
                 ) -> tuple[bool, str]:
    """(enabled, effort) for a phase. Thinking is reserved for genuine judgment:
    validate, the senior consult, and staged impact-class hunt leads."""
    if phase == "consult":
        return (True, "max")
    if phase in _THINK_HIGH:
        return (True, "high")
    if phase == "hunt" and case in _THINK_HUNT_CASES:
        return (True, "high")
    return (False, "")


# --- Senior consult layer (opus) ---------------------------------------------
CONSULT_REASONS = frozenset({"blocked", "strong_candidate", "unknown_surface",
                             "needs_chaining"})
CONSULT_PER_LEAD = 1               # max consults per surface item
CONSULT_ROUND_CAP = 2             # reserved upper bound on message rounds per consult
# Classes important enough that a validate-rejected candidate earns one forced consult.
IMPACT_CLASSES = frozenset({"rce", "ssrf", "auth-bypass", "mfa-bypass",
                            "account-takeover", "ato"})


def consult_budget(live_hosts: int) -> int:
    """Proportional opus consult budget per run: max(1, ceil(hosts / 5))."""
    return max(1, math.ceil((live_hosts or 0) / 5))


def compute_hunt_budget(explicit, live_hosts: int) -> int:
    """Effective hunt budget. An explicit --max-hunts is honored verbatim;
    when unset (None) scale with program size, floored at MAX_HUNTS, capped."""
    from math import ceil
    if explicit is not None:
        return explicit
    return max(MAX_HUNTS, min(HUNT_BUDGET_CAP, ceil(live_hosts * HUNT_PER_HOST)))
