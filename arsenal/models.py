"""Data models for the arsenal audit."""
from __future__ import annotations

from dataclasses import dataclass, field

DECISIONS = {"adopt", "merge", "rewrite", "drop"}
KINDS = {"skill", "tool", "command", "agent", "reference",
         "methodology", "template", "data"}


@dataclass
class RawAsset:
    id: str                       # "<short>/<name>", stable + unique
    source: str
    path: str
    name: str
    description: str | None
    vuln_class: str | None
    category: str | None
    has_code: bool
    has_tooling: bool
    kind: str


@dataclass
class Capability:
    id: str
    category: str | None
    impact_tier: int
    members: list[str]
    decision: str
    vuln_class: str | None = None
    canonical: str | None = None
    merge_from: list[str] = field(default_factory=list)
    rationale: str = ""
    target: str | None = None
