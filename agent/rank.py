"""Impact-first ordering of a subdomain's attack surface."""
from __future__ import annotations


def rank_surface(surface: list[dict]) -> list[dict]:
    # lower impact_tier = higher impact = first; stable within a tier
    return sorted(surface, key=lambda s: s.get("impact_tier", 3))
