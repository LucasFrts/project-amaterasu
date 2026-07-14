"""Vuln-class catalog (Spec 2, design 2026-07-14).

Single source of truth for the class vocabulary the hunter can reach: each class
maps to its skill, an applicability tier, and a base confidence. Pure DATA — the
enriched rule tables (endpoint_matrix, TRIAGE_TECH_RULES) and the always-on
baseline all read from here. Adding a class is a one-line edit.
"""
from __future__ import annotations

# tier: how a class becomes a lead.
#   always-on            -> emitted on every host regardless of fingerprint
#   tech-conditional     -> emitted on a fingerprint token match
#   endpoint-conditional -> emitted on a path/param/method signature match
#   kb-proposed          -> only the runtime feeder can add it
CATALOG: dict[str, dict] = {
    # always-on baseline (near-universal, cheap)
    "security-misconfig": {"skill": "web-vuln-reference",  "tier": "always-on", "base_conf": 0.3},
    "info-disclosure":    {"skill": "recon-leak-hunting",  "tier": "always-on", "base_conf": 0.3},
    "cors":               {"skill": "cors-misconfig",      "tier": "always-on", "base_conf": 0.3},
    "host-header":        {"skill": "host-header-injection","tier": "always-on", "base_conf": 0.3},
    # classic endpoint-conditional
    "rce":                {"skill": "rce-injection",       "tier": "endpoint-conditional", "base_conf": 0.5},
    "command-injection":  {"skill": "command-injection",   "tier": "endpoint-conditional", "base_conf": 0.5},
    "file-upload":        {"skill": "file-upload",         "tier": "endpoint-conditional", "base_conf": 0.5},
    "deserialization":    {"skill": "deserialization",     "tier": "endpoint-conditional", "base_conf": 0.3},
    "ssti":               {"skill": "ssti-hunting",        "tier": "endpoint-conditional", "base_conf": 0.4},
    "prompt-injection":   {"skill": "ai-llm-hunting",      "tier": "endpoint-conditional", "base_conf": 0.4},
    "supply-chain":       {"skill": "supply-chain-recon",  "tier": "kb-proposed", "base_conf": 0.3},
}


def always_on_classes() -> list[str]:
    return [c for c, m in CATALOG.items() if m["tier"] == "always-on"]


def always_on_leads(host: str) -> list[dict]:
    """One suspected-shaped signal per always-on class, for `host`."""
    return [
        {"vuln_class": c,
         "signal": f"always-on baseline class ({c})",
         "confidence": CATALOG[c]["base_conf"],
         "evidence": ""}
        for c in always_on_classes()
    ]
