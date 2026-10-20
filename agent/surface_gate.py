"""Adaptive, target-agnostic surface gate (depth-ab arm B, 2026-10-19).

A (host, vuln_class) whose hunts repeatedly come back with surface_reached=False
and no candidate is testing nothing — its probes keep landing on surface that
does not exist on this target (a class that is structurally dead here). Left
alone it keeps winning breadth-coverage slots every wave, spending budget on
404 guesses instead of on classes that actually reach surface.

The gate watches the deterministic `surface_reached` signal the hunt loop already
derives per lead (never class names, never any target-specific list) and, after
SURFACE_GATE_DEAD_AFTER consecutive misses for a (host, class), marks that pair
dead so the lead-selection path stops consuming slots on it. A single hunt that
DOES reach surface (or promotes a candidate) resets the counter — the gate is
adaptive, not a one-strike ban.

Arm-gated at the call site: the orchestrator only consults it under arm B, so
arm A behavior is unchanged.
"""
from __future__ import annotations

from amaterasu.agent import config
from amaterasu.agent.vuln_catalog import normalize_vuln_class


class SurfaceGate:
    def __init__(self, dead_after: int | None = None):
        self._dead_after = (config.SURFACE_GATE_DEAD_AFTER if dead_after is None
                            else dead_after)
        self._miss: dict[tuple[str, str], int] = {}
        self._dead: set[tuple[str, str]] = set()

    @staticmethod
    def _key(host: str, vuln_class) -> tuple[str, str]:
        return ((host or ""), normalize_vuln_class(str(vuln_class or "")))

    def record(self, host: str, vuln_class, *, surface_reached: bool,
               had_candidate: bool = False) -> None:
        """Fold one hunt outcome into the gate. A hit (surface reached OR a
        candidate promoted) resets the miss streak; a miss advances it and may
        gate the pair off once the streak reaches the threshold."""
        key = self._key(host, vuln_class)
        if surface_reached or had_candidate:
            self._miss[key] = 0
            return
        n = self._miss.get(key, 0) + 1
        self._miss[key] = n
        if n >= self._dead_after:
            self._dead.add(key)

    def is_dead(self, host: str, vuln_class) -> bool:
        """True once a (host, class) has crossed the consecutive-miss threshold —
        the lead-selection path should stop spending breadth slots on it."""
        return self._key(host, vuln_class) in self._dead

    def misses(self, host: str, vuln_class) -> int:
        """Current consecutive-miss streak for a (host, class) — for telemetry."""
        return self._miss.get(self._key(host, vuln_class), 0)
