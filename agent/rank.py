"""Impact-first ordering of a subdomain's attack surface."""
from __future__ import annotations


def rank_surface(surface: list[dict]) -> list[dict]:
    # lower impact_tier = higher impact = first; within a tier, higher rank_boost
    # first (the SP2 crawl signal: authed/state-changing/id-param). Items without
    # rank_boost default to 0 -> today's order, unchanged.
    return sorted(surface, key=lambda s: (s.get("impact_tier", 3), -s.get("rank_boost", 0)))
