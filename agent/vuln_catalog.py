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
    # info-disclosure long form (the LLM writes it out); the underscore variants
    # (info_disclosure / information_disclosure) are folded by the generic
    # separator normalization below, then resolved through these entries.
    "information-disclosure": "info-disclosure",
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
    # LLM output is untrusted: vuln_class may arrive as a list (e.g.
    # ["idor", "broken-auth"]) or other non-str. Take the first non-empty
    # string of a list/tuple (the primary class); anything else non-str -> "".
    if isinstance(vc, (list, tuple)):
        vc = next((x for x in vc if isinstance(x, str) and x.strip()), "")
    elif not isinstance(vc, str):
        vc = ""
    t = vc.strip().lower()
    # Underscore is a separator variant the LLM emits (info_disclosure,
    # open_redirect, ...). No canonical class token uses one, so fold '_'->'-'
    # — but ONLY when the hyphenated form is a known token (canonical or alias).
    # An unknown underscored token still passes through verbatim, preserving the
    # deliberate no-silent-merge contract above (an unknown '-' spelling and an
    # unknown '_' spelling stay distinct; only recognized classes get unified).
    if "_" in t:
        hyphenated = t.replace("_", "-")
        if hyphenated in _CANON_ALIASES or hyphenated in _canonical_set():
            t = hyphenated
    canon = _CANON_ALIASES.get(t, t)
    if elog is not None and canon not in _canonical_set():
        elog.subsystem("vuln_class_unrecognized", raw=t, canonical=canon,
                       caller=caller or "")
    return canon


# Narrative phrases the hunter writes in long form -> canonical class. Only the
# unambiguous ones; a token already in the canonical vocabulary needs no entry.
_PHRASE_SYNONYMS = {
    "cross-site scripting": "xss", "cross site scripting": "xss",
    "sql injection": "sqli", "insecure deserialization": "deserialization",
    "server-side request forgery": "ssrf", "remote code execution": "rce",
    "command injection": "command-injection", "local file inclusion": "lfi",
    "path traversal": "lfi", "broken access control": "auth-bypass",
    "information disclosure": "info-disclosure",
    "information-disclosure": "info-disclosure",
    "account takeover": "account-takeover",
}

_COERCE_VOCAB: "list[tuple[int, str, str]] | None" = None


def _coerce_vocab() -> "list[tuple[int, str, str]]":
    """(priority, needle, canonical) rows for freeform scanning, longest needle
    first so a specific phrase wins over a bare token at the same position."""
    global _COERCE_VOCAB
    if _COERCE_VOCAB is None:
        rows: list[tuple[str, str]] = []
        for c in _canonical_set():            # canonical tokens map to themselves
            rows.append((c, c))
        for alias, canon in _CANON_ALIASES.items():
            rows.append((alias, canon))
        for phrase, canon in _PHRASE_SYNONYMS.items():
            rows.append((phrase, canon))
        # longest needle first (specificity); dedup needles keeping first.
        seen: set[str] = set()
        uniq = []
        for needle, canon in sorted(rows, key=lambda r: -len(r[0])):
            if needle not in seen:
                seen.add(needle)
                uniq.append((needle, canon))
        _COERCE_VOCAB = [(len(n), n, c) for n, c in uniq]
    return _COERCE_VOCAB


def coerce_vuln_class(vc: str | None) -> str:
    """Best canonical class for a possibly editorialized freeform string, e.g.
    "sqli (union-based ...)" -> "sqli", "reflected xss / ... / ssrf" -> "xss".

    For ROUTING and TOOL SELECTION only (skill_dir_for, routing_gate,
    tool_playbook) — NOT for dedup/identity, which must keep normalize_vuln_class's
    deliberate passthrough so distinct findings never merge. A clean canonical
    token returns unchanged (idempotent); an unmapped string passes through like
    normalize. On a freeform string, scans for the EARLIEST recognized class
    token/phrase (ties broken by the longer/more-specific needle)."""
    t = normalize_vuln_class(vc)
    if not t or t in _canonical_set():
        return t
    import re
    best_pos: int | None = None
    best_len = -1
    best_canon = t
    for nlen, needle, canon in _coerce_vocab():
        m = re.search(r"(?<![a-z0-9])" + re.escape(needle) + r"(?![a-z0-9])", t)
        if m is None:
            continue
        pos = m.start()
        if best_pos is None or pos < best_pos or (pos == best_pos and nlen > best_len):
            best_pos, best_len, best_canon = pos, nlen, canon
    return best_canon


def __getattr__(name):  # module-level lazy attr for CANONICAL_CLASSES
    if name == "CANONICAL_CLASSES":
        return _canonical_set()
    raise AttributeError(name)
