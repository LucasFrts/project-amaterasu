"""The Strategist: a persistent offensive theory of the target (spec §3). It
reflects on deterministic triggers, produces a TargetTheory, persists it to
RunMemory, and hands the hunter a directed briefing. It NEVER confirms and NEVER
sends attack traffic — the reflection is a read-only completion; confirmation
stays with the deterministic validate/replay/scope layers."""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field

from amaterasu.agent.config import (STRATEGIST_FLOOR_SECONDS,
                                     strategist_budget)
from amaterasu.agent.memory.record import MemoryRecord


@dataclass
class TargetTheory:
    hypotheses: list[dict] = field(default_factory=list)
    strategy: dict = field(default_factory=dict)
    impact_bet: dict = field(default_factory=dict)

    @classmethod
    def from_reply(cls, data) -> "TargetTheory | None":
        if not isinstance(data, dict):
            return None
        if not any(k in data for k in ("hypotheses", "strategy", "impact_bet")):
            return None
        hyps = data.get("hypotheses")
        strat = data.get("strategy")
        bet = data.get("impact_bet")
        return cls(
            hypotheses=hyps if isinstance(hyps, list) else [],
            strategy=strat if isinstance(strat, dict) else {},
            impact_bet=bet if isinstance(bet, dict) else {},
        )

    def _focus(self) -> str:
        return str(self.strategy.get("focus_class", "")).strip()

    def briefing(self) -> str:
        focus = self._focus()
        why = str(self.strategy.get("why", "")).strip()
        bet_claim = str(self.impact_bet.get("claim", "")).strip()
        bet_need = str(self.impact_bet.get("needs_to_confirm", "")).strip()
        if not focus and not bet_claim:
            return ""
        lines = ["BRIEFING (from the Strategist — your current theory of this target):"]
        if focus:
            lines.append(f"- directive: focus {focus}"
                         + (f" because {why}" if why else ""))
        if bet_claim:
            lines.append(f"- impact_bet to prove: {bet_claim}"
                         + (f" — confirm by: {bet_need}" if bet_need else ""))
        return "\n".join(lines) + "\n"

    def to_record(self, host: str, ts: str) -> MemoryRecord:
        return MemoryRecord(
            host=host or "",
            vuln_class=self._focus(),
            kind="reflection",
            claim=self._focus() or "theory",
            text=json.dumps({
                "hypotheses": self.hypotheses,
                "strategy": self.strategy,
                "impact_bet": self.impact_bet,
            }, default=str, sort_keys=True)[:800],
            ts=ts or "",
        )


class StrategistLedger:
    """Deterministic gating for reflections: proportional budget + floor between
    reflections + ceiling of one per lead + a state-hash dedup so an unchanged
    blackboard never re-reflects. Mirrors ConsultLedger; zero LLM."""

    def __init__(self, live_hosts: int, *,
                 floor_seconds: int = STRATEGIST_FLOOR_SECONDS,
                 clock=time.monotonic):
        self.remaining = strategist_budget(live_hosts)
        self._floor = floor_seconds
        self._clock = clock
        self._last_ts: float | None = None
        self._last_hash: str | None = None
        self._reflected_leads: set[str] = set()

    def should_reflect(self, *, trigger: str, state_hash: str,
                       lead_key: str, now: float | None = None) -> bool:
        if not trigger or self.remaining <= 0:
            return False
        if lead_key in self._reflected_leads:
            return False
        if self._last_hash is not None and state_hash == self._last_hash:
            return False
        now = self._clock() if now is None else now
        if self._last_ts is not None and (now - self._last_ts) < self._floor:
            return False
        return True

    def record(self, *, state_hash: str, lead_key: str,
               now: float | None = None) -> None:
        self.remaining -= 1
        self._last_ts = self._clock() if now is None else now
        self._last_hash = state_hash
        self._reflected_leads.add(lead_key)


def state_digest(sd_state: dict) -> str:
    """Deterministic compact summary of a host's blackboard state — the pull input
    to a reflection AND the basis for the dedup state-hash (spec §3.2)."""
    st = sd_state or {}
    conf = len(st.get("confirmed", []) or [])
    cand = len(st.get("candidates", []) or [])
    hyps = [str(h.get("vuln_class", "") or "")
            + (f":{h.get('reason','')}" if h.get("reason") else "")
            for h in (st.get("hypotheses", []) or [])]
    kills = [str(p.get("vuln_class", "") or "")
             for p in (st.get("probe_memory", []) or [])
             if p.get("verdict") == "killed"]
    susp = [str(s.get("vuln_class", "") or "") for s in (st.get("suspected", []) or [])]
    return (f"CONFIRMED={conf} CANDIDATES={cand}\n"
            f"OPEN_HYPOTHESES={sorted(hyps)}\n"
            f"RECENT_KILLS={sorted(set(kills))}\n"
            f"SUSPECTED={susp}")


def _render_hits(recall_hits: list[dict]) -> str:
    if not recall_hits:
        return "(memory empty this run)"
    lines = []
    for h in recall_hits:
        tier = h.get("tier", "run")
        stale = " [stale]" if h.get("stale") else ""
        lines.append(f"- ({tier}{stale}) {str(h.get('claim',''))[:100]}")
    return "\n".join(lines)


def reflect_body(host: str, digest: str, recall_hits: list[dict]) -> str:
    return (
        f"You are maintaining the offensive theory of target host {host}.\n"
        "You NEVER confirm a finding and you NEVER send traffic — you reason and "
        "direct the hunter. Confirmation is the deterministic validator's job.\n\n"
        f"CURRENT BLACKBOARD STATE (deterministic truth):\n{digest}\n\n"
        f"WHAT MEMORY RECALLS (retrieval-mediated — a `[stale]` hit is from an older "
        f"run, re-check not trust):\n{_render_hits(recall_hits)}\n\n"
        "Update the theory. Return a single ```json``` object with this shape:\n"
        '{"hypotheses":[{"claim":str,"evidence_for":str,"evidence_against":str,'
        '"confidence":number,"next_move":str}],'
        '"strategy":{"focus_class":str,"why":str,"deprioritized":[str]},'
        '"impact_bet":{"claim":str,"needs_to_confirm":str}}\n'
        "Pick ONE focus_class the hunter should pursue next and the impact_bet worth "
        "proving. Be concrete and short."
    )
