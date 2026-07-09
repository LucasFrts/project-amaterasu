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
