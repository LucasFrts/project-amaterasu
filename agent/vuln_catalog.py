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
    "jwt":                {"skill": "jwt-attack",         "tier": "tech-conditional", "base_conf": 0.5},
    "laravel":            {"skill": "hunt-laravel",       "tier": "tech-conditional", "base_conf": 0.5},
    "nodejs":             {"skill": "hunt-nodejs",        "tier": "tech-conditional", "base_conf": 0.4},
    "nextjs":             {"skill": "hunt-nextjs",        "tier": "tech-conditional", "base_conf": 0.4},
    "springboot":         {"skill": "hunt-springboot",    "tier": "tech-conditional", "base_conf": 0.5},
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


# Canonical vocabulary = the emit-rule classes plus the catalog keys. Kept as a
# module-level import to avoid a cycle: endpoint_matrix imports vuln_catalog, so we
# import EMITTED_CLASSES lazily inside the function on first use.
_CANON_ALIASES = {
    # named duplicates the LLM emits in long form:
    "sql-injection": "sqli",
    "rce-injection": "rce",
    "command-injection-rce": "command-injection",
    # class-collapsing aliases (mirror personas._SKILL_ALIASES so class == skill):
    "broken-access-control": "auth-bypass",
    "broken-auth": "auth-bypass",
    "broken-authentication": "auth-bypass",
    "ato": "account-takeover",
    "source-code-disclosure": "info-disclosure",
}

_CANONICAL_CLASSES: "frozenset[str] | None" = None


def _canonical_set() -> "frozenset[str]":
    global _CANONICAL_CLASSES
    if _CANONICAL_CLASSES is None:
        from amaterasu.agent.endpoint_matrix import EMITTED_CLASSES
        _CANONICAL_CLASSES = frozenset(EMITTED_CLASSES) | frozenset(CATALOG)
    return _CANONICAL_CLASSES


def normalize_vuln_class(vc: str, *, elog=None, caller: str | None = None) -> str:
    """Canonical class token. Collapses known long-form/alias spellings into the
    single form used by the emit rules (EMITTED_CLASSES) and CATALOG; unknown
    tokens pass through lower-cased and stripped. Idempotent.

    This pass-through is a DELIBERATE design decision — guessing at an unknown
    token would silently merge genuinely distinct findings (see
    finding_gate.py's canonical_finding_class docstring for the same tradeoff).
    `elog` is purely additive visibility into how often that drift happens: when
    given (any object with a `.subsystem(name, **counters)` method — the same
    telemetry sink used elsewhere in agent/, e.g. the `msf_match`/`off_lead`
    subsystem events), a token outside CANONICAL_CLASSES logs one
    `vuln_class_unrecognized` event naming the raw token and the caller that saw
    it. No `elog` (the default) means no telemetry and zero behavior change."""
    t = (vc or "").strip().lower()
    canon = _CANON_ALIASES.get(t, t)
    if elog is not None and canon not in _canonical_set():
        elog.subsystem("vuln_class_unrecognized", raw=t, canonical=canon,
                       caller=caller or "")
    return canon


def __getattr__(name):  # module-level lazy attr for CANONICAL_CLASSES
    if name == "CANONICAL_CLASSES":
        return _canonical_set()
    raise AttributeError(name)
