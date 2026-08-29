"""Single registry of everything amaterasu can do — arsenal tools, skills,
hunt personas, and the full pipeline — as uniform Capability objects any
caller (an interactive Claude Code session today, an autonomous agent loop
later) can list and invoke without knowing each backend's own shape."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Capability:
    id: str
    kind: str                    # "arsenal_tool" | "skill" | "persona" | "pipeline"
    category: str
    vuln_class: str | None
    description: str
    required_args: list[str]


def _load_arsenal_capabilities() -> list[Capability]:
    from amaterasu.arsenal.registry import load_registry
    caps = []
    for tool in load_registry():
        required = ["target"]
        if tool.get("requires_confirmation"):
            required.append("confirm")
        caps.append(Capability(
            id=tool["name"], kind="arsenal_tool", category=tool.get("category", ""),
            vuln_class=None, description=tool.get("when_to_use", ""),
            required_args=required))
    return caps


def _load_skill_capabilities() -> list[Capability]:
    from pathlib import Path
    from amaterasu.rag.ingest import parse_md
    from amaterasu.agent.config import SKILLS_DIR
    caps = []
    for skill_dir in sorted(SKILLS_DIR.iterdir()):
        md = skill_dir / "SKILL.md"
        if not md.exists():
            continue
        fm, _body = parse_md(md.read_text(encoding="utf-8"))
        caps.append(Capability(
            id=fm.get("capability_id", skill_dir.name), kind="skill",
            category=fm.get("category", ""), vuln_class=fm.get("vuln_class"),
            description=fm.get("description", ""), required_args=[]))
    return caps


def _load_persona_capabilities() -> list[Capability]:
    from amaterasu.agent.config import ROLES_DIR
    caps = []
    for role_file in sorted(ROLES_DIR.glob("*.md")):
        caps.append(Capability(
            id=role_file.stem, kind="persona", category="hunt",
            vuln_class=None, description=f"amaterasu hunt persona: {role_file.stem}",
            required_args=["target", "in_scope"]))
    return caps


def _load_pipeline_capability() -> list[Capability]:
    return [Capability(
        id="full_hunt", kind="pipeline", category="pipeline", vuln_class=None,
        description="Run the full amaterasu hunt pipeline (recon through "
                    "report) unchanged, via the existing orchestrator CLI.",
        required_args=["target", "in_scope"])]
