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
