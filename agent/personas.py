"""Inject specialized agent personas + the matching A2 skill into agent prompts.

Without this the orchestrator dispatched a generic `claude -p` with only a one-word
role label — wasting the role personas (agent/roles/*.md) and the 60 hunting skills
(arsenal/skills/*/SKILL.md). build_context() assembles persona + skill so each agent
gets its specialized instructions and domain technique.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from amaterasu.agent.config import ROLES_DIR, SKILL_BUDGET_CHARS, SKILLS_DIR

# vuln_class -> skill dir for the non-obvious cases. The "<class>-hunting" and
# bare "<class>" forms are tried automatically, so only aliases live here.
_SKILL_ALIASES = {
    "rce": "rce-injection", "command-injection": "command-injection",
    "lfi": "lfi-path-traversal", "path-traversal": "lfi-path-traversal",
    "cors": "cors-misconfig", "ldap": "ldap-injection",
    "host-header": "host-header-injection", "race": "race-condition",
    "web-cache": "web-cache-poisoning", "cache-poisoning": "web-cache-poisoning",
    "graphql": "graphql-security", "oauth": "oauth-saml-sso",
    "saml": "oauth-saml-sso", "sso": "oauth-saml-sso", "mfa": "mfa-bypass",
    "broken-access-control": "auth-bypass", "broken-auth": "auth-bypass",
    "ato": "account-takeover",
}
# Roles whose skill is fixed (always inlined).
_ROLE_SKILL = {"validate": "finding-validation", "report": "report-writing",
               "recon": "web-recon-pipeline"}
# Hunt with no known vuln_class (root surface): name these for the agent to pull
# via rag_search after it recons and picks a class.
_HUNT_DEFAULTS = ["methodology-mindset", "attack-surface-ranking"]


def _strip_frontmatter(text: str) -> str:
    if text.startswith("---"):
        end = text.find("\n---", 3)
        if end != -1:
            nl = text.find("\n", end + 1)
            return text[nl + 1:].lstrip("\n") if nl != -1 else ""
    return text


@lru_cache(maxsize=None)
def load_role(role: str) -> str:
    p = Path(ROLES_DIR) / f"{role}.md"
    return _strip_frontmatter(p.read_text(encoding="utf-8")) if p.exists() else ""


def skill_dir_for(vuln_class: str | None) -> str | None:
    vc = (vuln_class or "").strip().lower()
    if not vc:
        return None
    if vc in _SKILL_ALIASES:
        return _SKILL_ALIASES[vc]
    for cand in (f"{vc}-hunting", vc):
        if (Path(SKILLS_DIR) / cand / "SKILL.md").exists():
            return cand
    return None


@lru_cache(maxsize=None)
def load_skill(name: str) -> str:
    p = Path(SKILLS_DIR) / name / "SKILL.md"
    if not p.exists():
        return ""
    return _strip_frontmatter(p.read_text(encoding="utf-8"))[:SKILL_BUDGET_CHARS]


def _first_mappable(vuln_class) -> str | None:
    """From a class (or list of classes), return the first that maps to a skill."""
    classes = vuln_class if isinstance(vuln_class, (list, tuple)) else [vuln_class]
    for v in classes:
        if skill_dir_for(v):
            return v
    return classes[0] if classes else None


def build_context(role: str, vuln_class=None) -> str:
    """Persona + matching-skill block for a role, ready to prepend to a prompt."""
    parts: list[str] = []
    persona = load_role(role)
    if persona:
        parts.append(f"# AGENT PERSONA ({role})\n{persona}")

    inline: list[str] = []
    name_only: list[str] = []
    if role == "hunt":
        sd = skill_dir_for(_first_mappable(vuln_class))
        if sd:
            inline.append(sd)
        else:
            name_only = _HUNT_DEFAULTS
    elif role in _ROLE_SKILL:
        inline.append(_ROLE_SKILL[role])

    for name in inline:
        txt = load_skill(name)
        if txt:
            parts.append(f"# SKILL: {name}\n{txt}")
    if name_only:
        parts.append("# SKILLS TO PULL via rag_search: " + ", ".join(name_only)
                     + "\nRecon the surface, identify the likely vuln class, then pull "
                       "the matching skill with rag_search before probing.")
    return "\n\n".join(parts)
