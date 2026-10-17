"""Senior-consult layer: detect a hunt's consult request, gate it (whitelist +
evidence bar + per-run budget + per-lead cap + situation cache). Pure logic; the
orchestrator owns the actual senior dispatch and the continued-hunt loop."""
from __future__ import annotations

import json
from pathlib import Path

from amaterasu.agent.config import CONSULT_PER_LEAD, CONSULT_REASONS, consult_budget


def is_consult(data) -> bool:
    """True if a hunt reply is a consult request, not candidate findings."""
    return isinstance(data, dict) and (
        data.get("reason") in CONSULT_REASONS or data.get("status") == "consult")


def validate_request(req) -> str | None:
    """Return the reason code if the request is admissible, else None.

    Admissible = dict, whitelisted reason, AND carries concrete evidence: a
    non-empty `signal` string and a non-empty `tried` list. The evidence bar
    kills lazy "I'm stuck, no data" consults that would waste an opus call."""
    if not isinstance(req, dict):
        return None
    reason = req.get("reason")
    if reason not in CONSULT_REASONS:
        return None
    if not str(req.get("signal", "")).strip():
        return None
    tried = req.get("tried")
    if not isinstance(tried, (list, tuple)) or not tried:
        return None
    return reason


def situation_key(req: dict) -> str:
    """Dedup key: same host+class+signal reuses cached advice instead of re-spending."""
    return "|".join(str(req.get(k, "")).strip().lower()
                    for k in ("host", "vuln_class", "signal"))


class ConsultLedger:
    """Per-run opus budget + per-lead cap + advice cache."""

    def __init__(self, live_hosts: int, *, per_lead: int = CONSULT_PER_LEAD,
                 cache_path: Path | None = None, cve_analyst_hosts: int = 0):
        self.remaining = consult_budget(live_hosts, cve_analyst_hosts)
        self._per_lead = per_lead
        self._lead_counts: dict[str, int] = {}
        self._cache_path = Path(cache_path) if cache_path else None
        self._cache: dict[str, dict] = {}
        if self._cache_path and self._cache_path.exists():
            try:
                self._cache = json.loads(self._cache_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                self._cache = {}   # corrupt/unreadable cache → start empty, never crash

    def admit(self, lead_key: str, req: dict) -> bool:
        """May we spend a consult on this lead now? Does not consume budget."""
        if validate_request(req) is None:
            return False
        if self.remaining <= 0:
            return False
        return self._lead_counts.get(lead_key, 0) < self._per_lead

    def record(self, lead_key: str) -> None:
        """Consume one budget unit for a lead (call only on a real opus dispatch)."""
        self.remaining -= 1
        self._lead_counts[lead_key] = self._lead_counts.get(lead_key, 0) + 1

    def cache_get(self, req: dict):
        return self._cache.get(situation_key(req))

    def cache_put(self, req: dict, advice: dict) -> None:
        self._cache[situation_key(req)] = advice
        if self._cache_path:
            try:
                self._cache_path.parent.mkdir(parents=True, exist_ok=True)
                self._cache_path.write_text(json.dumps(self._cache), encoding="utf-8")
            except OSError:
                pass   # durability is best-effort; never block the hunt
