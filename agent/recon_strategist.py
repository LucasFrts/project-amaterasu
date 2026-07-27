"""The Recon-Strategist: decides which recon-checklist stages deserve deeper
coverage on a host, grounded in the recon-playbook skill (spec: Part 3 of
docs/superpowers/specs/2026-07-27-recon-checklist-hackbot-design.md). It NEVER
sends traffic itself — it only names stages; the orchestrator dispatches them
through the same scope-gated runner_fn every deterministic recon stage uses."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ReconTheory:
    stages: list[dict] = field(default_factory=list)

    @classmethod
    def from_reply(cls, data) -> "ReconTheory | None":
        if not isinstance(data, dict):
            return None
        if "stages" not in data:
            return None
        stages = data.get("stages")
        return cls(stages=stages if isinstance(stages, list) else [])


def _render_recall_hits(recall_hits: list[dict]) -> str:
    if not recall_hits:
        return "(memory empty this run)"
    lines = []
    for h in recall_hits:
        tier = h.get("tier", "run")
        lines.append(f"- ({tier}) {str(h.get('claim', ''))[:150]}")
    return "\n".join(lines)


def recon_strategist_body(host: str, digest: str, recall_hits: list[dict]) -> str:
    return (
        f"You are deciding recon depth for host {host}.\n"
        "You NEVER send traffic yourself — you only name which recon-checklist "
        "stages deserve deeper coverage here and why. The orchestrator dispatches "
        "your chosen stages through the existing scope-gated tool runner.\n\n"
        f"CURRENT SURFACE STATE (deterministic truth):\n{digest}\n\n"
        f"WHAT MEMORY RECALLS (a stage that already ran with no new surface on a "
        f"prior run of this same target is a dead end, not worth repeating):\n"
        f"{_render_recall_hits(recall_hits)}\n\n"
        "Ground your choice in the recon-playbook skill's checklist sections. "
        "Return a single ```json``` object with this shape:\n"
        '{"stages": [{"tool": str, "host": str, "reason": str}]}\n'
        "Name only stages that are genuinely warranted by the current surface "
        "state (e.g. a port scan only if no WAF/CDN is present; a brute-force "
        "content-discovery pass only if the crawl surface is thin). Empty "
        "stages array if nothing further is warranted. Be concrete and short."
    )
