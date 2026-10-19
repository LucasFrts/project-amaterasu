"""Dataclasses for battery exploit templates (nuclei-style, hand-authored).

A Template declares, deterministically: when it applies to a host (`match`),
what single request to send (`send`), and the code oracle that judges the
response (`oracle`). It carries NO execution logic — `executor.py` runs it.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Match:
    """When a template applies to a host."""

    tech_sig: list[str] = field(default_factory=lambda: ["*"])
    param_profile: list[str] = field(default_factory=list)
    path_profile: list[str] = field(default_factory=list)


@dataclass
class Send:
    """The single request a template fires (injection is deterministic)."""

    method: str = "GET"
    inject_at: str = "param"  # param | path | header | body
    payload_ref: str | None = None
    payload: str | None = None
    content_type: str | None = None
    header_name: str | None = None


@dataclass
class OracleSpec:
    """How the response is judged. Field order is positional-stable."""

    type: str = "diff"
    expect: str | None = None
    marker: str | None = None
    confirm: list[dict] = field(default_factory=list)


@dataclass
class Template:
    id: str
    vuln_class: str
    match: Match
    send: Send
    oracle: OracleSpec
    impact_tier: str = "medium"
    tier: str = "weak"  # strong | weak
    safety: str = "read-only"  # documentation only; payload_gate is the real gate
