"""The Recon-Strategist: decides which recon-checklist stages deserve deeper
coverage on a host, grounded in the recon-playbook skill (spec: Part 3 of
docs/superpowers/specs/2026-07-27-recon-checklist-hackbot-design.md). It NEVER
sends traffic itself — it only names stages; the orchestrator dispatches them
through the same scope-gated runner_fn every deterministic recon stage uses."""
from __future__ import annotations

import hashlib

from dataclasses import dataclass, field

from amaterasu.agent.config import MODEL_HEAVY
from amaterasu.agent.dispatch import run_agent as _default_run_agent
from amaterasu.agent.strategist import state_digest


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


def recon_strategist_body(host: str, digest: str, recall_hits: list[dict],
                          policy_denials: list[str] | None = None) -> str:
    return (
        f"You are deciding recon depth for host {host}.\n"
        "You NEVER send traffic yourself — you only name which recon-checklist "
        "stages deserve deeper coverage here and why. The orchestrator dispatches "
        "your chosen stages through the existing scope-gated tool runner.\n\n"
        f"CURRENT SURFACE STATE (deterministic truth):\n{digest}\n\n"
        f"WHAT MEMORY RECALLS (a stage that already ran with no new surface on a "
        f"prior run of this same target is a dead end, not worth repeating):\n"
        f"{_render_recall_hits(recall_hits)}\n\n"
        f"POLICY-DENIED (never suggest these — this program's ROE forbids "
        f"them): {', '.join(policy_denials) if policy_denials else '(none)'}\n\n"
        "Ground your choice in the recon-playbook skill's checklist sections. "
        "Return a single ```json``` object with this shape:\n"
        '{"stages": [{"tool": str, "host": str, "reason": str}]}\n'
        "Name only stages that are genuinely warranted by the current surface "
        "state (e.g. a port scan only if no WAF/CDN is present; a brute-force "
        "content-discovery pass only if the crawl surface is thin). Empty "
        "stages array if nothing further is warranted. Be concrete and short."
    )


class ReconStrategist:
    """Bounded reasoning call deciding recon-checklist depth per host (Part 3).
    Reuses StrategistLedger's gating as-is — budget/floor/dedup are generic,
    not hunt-specific. Fail-safe: any error -> None, recon continues at
    whatever deterministic depth already ran (spec: never load-bearing)."""

    def __init__(self, *, provider, in_scope, ledger, model=None, elog=None,
                 run_agent_fn=_default_run_agent, recall_fn=None, thinking=None):
        self.provider = provider
        self.in_scope = in_scope
        self.ledger = ledger
        self.model = model or MODEL_HEAVY
        self.elog = elog
        self._run_agent = run_agent_fn
        self._recall = recall_fn or (lambda *a, **kw: [])
        self._thinking = thinking

    def suggest(self, host, sd_state, *, trigger, lead_key, recall_hits=None,
                policy_denials: list[str] | None = None):
        try:
            digest = state_digest(sd_state)
            state_hash = hashlib.sha256(digest.encode("utf-8")).hexdigest()
            if not self.ledger.should_reflect(
                    trigger=trigger, state_hash=state_hash, lead_key=lead_key):
                return None
            hits = recall_hits if recall_hits is not None else self._recall(
                f"{host} recon stages dead ends")
            res = self._run_agent(
                "recon_strategist",
                recon_strategist_body(host, digest, hits, policy_denials),
                self.in_scope, provider=self.provider, model=self.model,
                thinking=self._thinking, tools_on=False)
            theory = ReconTheory.from_reply(
                res.get("data") if isinstance(res, dict) else None)
            if theory is None:
                return None
            self.ledger.record(state_hash=state_hash, lead_key=lead_key)
            if self.elog is not None:
                try:
                    self.elog.emit("recon_theory", host=host, phase="triage",
                                   detail={"stage_count": len(theory.stages),
                                           "trigger": trigger})
                except Exception:
                    pass
            return theory
        except Exception as exc:
            print(f"recon_strategist: suggest failed ({exc}) — recon continues at deterministic depth")
            return None
