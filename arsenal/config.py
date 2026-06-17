"""Sources registry + paths for the arsenal audit."""
from __future__ import annotations

from pathlib import Path

WORKSPACE = Path(".")                       # repo root (CWD at runtime)
ARSENAL_DIR = Path("amaterasu/arsenal")
RAW_INVENTORY = ARSENAL_DIR / "raw_inventory.json"
MANIFEST = ARSENAL_DIR / "manifest.yaml"
SKILLS_DIR = ARSENAL_DIR / "skills"

# High-impact vuln classes the coverage audit must not leave uncovered.
HIGH_IMPACT_CLASSES = {
    "rce", "command-injection", "deserialization",
    "ssrf", "sqli", "auth-bypass", "idor", "ssti",
}

# Each entry: how to walk one source location.
#   root:     path relative to WORKSPACE
#   source:   long source name (for provenance)
#   short:    id prefix
#   parser:   key into extract.PARSERS
#   glob:     glob under root (ignored for parser "tool_dir")
#   category: fixed category, or None to infer
#   kind:     RawAsset.kind for assets from this source
SOURCES = [
    # Migrated in-tree: amaterasu's own skills/commands/agents (was claude-bug-bounty/*).
    {"root": "amaterasu/skills", "source": "amaterasu", "short": "ama",
     "parser": "yaml_skill", "glob": "*/SKILL.md", "category": None, "kind": "skill"},
    {"root": "amaterasu/commands", "source": "amaterasu", "short": "ama",
     "parser": "command", "glob": "*.md", "category": "command", "kind": "command"},
    {"root": "amaterasu/agents", "source": "amaterasu", "short": "ama",
     "parser": "command", "glob": "*.md", "category": "agent", "kind": "agent"},
    # Vendored audit corpora (build-time only) — kept inside amaterasu/dependencies/
    # so the coverage audit never reaches into sibling checkouts.
    {"root": "amaterasu/dependencies/audit-sources/Claude-BugHunter/skills",
     "source": "Claude-BugHunter", "short": "bughunter",
     "parser": "yaml_skill", "glob": "*/SKILL.md", "category": None, "kind": "skill"},
    {"root": "amaterasu/dependencies/audit-sources/Claude-BugHunter/commands",
     "source": "Claude-BugHunter", "short": "bughunter",
     "parser": "command", "glob": "*.md", "category": "command", "kind": "command"},
    {"root": "amaterasu/dependencies/audit-sources/Claude-Red/Skills",
     "source": "Claude-Red", "short": "claude-red",
     "parser": "redteam_skill", "glob": "*/*/SKILL.md", "category": None, "kind": "skill"},
    {"root": "amaterasu/dependencies/audit-sources/bug-reaper-main/references/vulnerabilities",
     "source": "bug-reaper-main",
     "short": "bug-reaper", "parser": "markdown_doc", "glob": "*.md",
     "category": "vuln-ref", "kind": "reference"},
    {"root": "amaterasu/dependencies/audit-sources/bug-reaper-main/references/platforms",
     "source": "bug-reaper-main",
     "short": "bug-reaper", "parser": "markdown_doc", "glob": "*.md",
     "category": "platform", "kind": "reference"},
    {"root": "amaterasu/dependencies/audit-sources/data/methodology", "source": "data",
     "short": "data",
     "parser": "markdown_doc", "glob": "*.md", "category": "methodology", "kind": "methodology"},
    {"root": "amaterasu/dependencies/audit-sources/data/docs", "source": "data", "short": "data",
     "parser": "markdown_doc", "glob": "*.md", "category": "reference", "kind": "reference"},
    {"root": "amaterasu/dependencies/audit-sources/tooling", "source": "tooling",
     "short": "tooling",
     "parser": "tool_dir", "glob": "*", "category": "utility", "kind": "tool"},
    {"root": "amaterasu/dependencies/audit-sources/scripts", "source": "scripts",
     "short": "scripts",
     "parser": "script_file", "glob": "*.py", "category": "utility", "kind": "tool"},
    {"root": "amaterasu/dependencies/audit-sources/scripts", "source": "scripts",
     "short": "scripts",
     "parser": "script_file", "glob": "*.sh", "category": "utility", "kind": "tool"},
]

# --- A3: tool runner ---
# Vendored under amaterasu/dependencies/ (resolved relative to this file, not CWD)
# so the runner never depends on an external claude-bug-bounty/ checkout that can
# move or disappear.
_DEPS = Path(__file__).resolve().parent.parent / "dependencies"
EXTERNAL_ARSENAL = _DEPS / "external_arsenal.sh"
SCOPE_CHECKER = _DEPS / "scope_checker.py"
TOOL_CANDIDATES = ARSENAL_DIR / "tool-candidates.json"
TOOLS_YAML = ARSENAL_DIR / "tools.yaml"
TOOL_CARDS_DIR = ARSENAL_DIR / "tool-cards"
CONTAINER = "amaterasu-arsenal"
