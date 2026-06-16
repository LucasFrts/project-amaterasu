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
    {"root": "claude-bug-bounty/skills", "source": "claude-bug-bounty", "short": "cbb",
     "parser": "yaml_skill", "glob": "*/SKILL.md", "category": None, "kind": "skill"},
    {"root": "claude-bug-bounty/commands", "source": "claude-bug-bounty", "short": "cbb",
     "parser": "command", "glob": "*.md", "category": "command", "kind": "command"},
    {"root": "claude-bug-bounty/agents", "source": "claude-bug-bounty", "short": "cbb",
     "parser": "command", "glob": "*.md", "category": "agent", "kind": "agent"},
    {"root": "Claude-BugHunter/skills", "source": "Claude-BugHunter", "short": "bughunter",
     "parser": "yaml_skill", "glob": "*/SKILL.md", "category": None, "kind": "skill"},
    {"root": "Claude-BugHunter/commands", "source": "Claude-BugHunter", "short": "bughunter",
     "parser": "command", "glob": "*.md", "category": "command", "kind": "command"},
    {"root": "Claude-Red/Skills", "source": "Claude-Red", "short": "claude-red",
     "parser": "redteam_skill", "glob": "*/*/SKILL.md", "category": None, "kind": "skill"},
    {"root": "bug-reaper-main/references/vulnerabilities", "source": "bug-reaper-main",
     "short": "bug-reaper", "parser": "markdown_doc", "glob": "*.md",
     "category": "vuln-ref", "kind": "reference"},
    {"root": "bug-reaper-main/references/platforms", "source": "bug-reaper-main",
     "short": "bug-reaper", "parser": "markdown_doc", "glob": "*.md",
     "category": "platform", "kind": "reference"},
    {"root": "data/methodology", "source": "data", "short": "data",
     "parser": "markdown_doc", "glob": "*.md", "category": "methodology", "kind": "methodology"},
    {"root": "data/docs", "source": "data", "short": "data",
     "parser": "markdown_doc", "glob": "*.md", "category": "reference", "kind": "reference"},
    {"root": "tooling", "source": "tooling", "short": "tooling",
     "parser": "tool_dir", "glob": "*", "category": "utility", "kind": "tool"},
    {"root": "scripts", "source": "scripts", "short": "scripts",
     "parser": "script_file", "glob": "*.py", "category": "utility", "kind": "tool"},
    {"root": "scripts", "source": "scripts", "short": "scripts",
     "parser": "script_file", "glob": "*.sh", "category": "utility", "kind": "tool"},
]

# --- A3: tool runner ---
EXTERNAL_ARSENAL = Path("claude-bug-bounty/tools/external_arsenal.sh")
SCOPE_CHECKER = Path("claude-bug-bounty/tools/scope_checker.py")
TOOL_CANDIDATES = ARSENAL_DIR / "tool-candidates.json"
TOOLS_YAML = ARSENAL_DIR / "tools.yaml"
TOOL_CARDS_DIR = ARSENAL_DIR / "tool-cards"
CONTAINER = "amaterasu-arsenal"
