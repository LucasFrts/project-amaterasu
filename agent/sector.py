"""Deterministic sector detection from fingerprint tokens + program context.

Maps a target to an industry vertical so triage can point the agent at the
sector baseline in RAG. Pure code, no LLM, no file I/O — `context_text` is
injected by the caller. (spec: 2026-06-27-sector-intel-rag-design.md)
"""
from __future__ import annotations

import re

from amaterasu.agent.fingerprint import flat_tech

SECTOR_MIN_CONFIDENCE = 0.4

# sector -> {tech_tokens (matched against fingerprint tech), context_keywords
# (matched against program-context text)}. Substring match, lowercased.
SECTOR_TRIGGERS: dict[str, dict[str, list[str]]] = {
    "healthcare": {
        "tech_tokens": ["epic", "cerner", "fhir", "dicom", "openemr", "meditech",
                        "athenahealth", "nextgen", "allscripts"],
        "context_keywords": ["hospital", "clinic", "patient", "ehr", "hipaa",
                             "health", "medical", "phi", "pacs"],
    },
    "finance": {
        "tech_tokens": ["temenos", "finacle", "fiserv", "jack henry", "swift",
                        "fidessa", "aladdin"],
        "context_keywords": ["bank", "trading", "payment", "fintech", "lending",
                            "broker", "insurance", "pci"],
    },
    "ics-scada": {
        "tech_tokens": ["niagara", "tridium", "scada", "modbus", "ifix", "proficy"],
        "context_keywords": ["scada", "plc", "utility", "energy", "ics",
                            "industrial", "substation"],
    },
    "iot-soho": {
        "tech_tokens": ["hikvision", "dahua", "boa/", "routeros", "webcamxp"],
        "context_keywords": ["iot", "camera", "smart home", "soho", "firmware",
                            "surveillance"],
    },
    "government": {
        "tech_tokens": ["govcms", "civicplus", "granicus"],
        "context_keywords": ["government", "municipal", "public sector", "agency",
                            "council", "ministry", ".gov"],
    },
    "maritime-aviation-auto": {
        "tech_tokens": ["acars", "telematics"],
        "context_keywords": ["maritime", "shipping", "aviation", "airline",
                            "automotive", "vessel", "fleet", "logistics"],
    },
}

_TECH_CONF = 0.7
_KEYWORD_CONF = 0.4
_BOTH_BONUS = 0.2


def _matches(token: str, blob: str) -> bool:
    """Word-boundary match for short alphabetic tokens; substring match otherwise.

    Avoids false positives like "ics" inside "analytics"/"metrics"/"logistics".
    Longer tokens and tokens containing non-alpha chars (spaces, ".", "/") use
    cheap substring matching.
    """
    if len(token) <= 5 and token.isalpha():
        return re.search(rf"\b{re.escape(token)}\b", blob) is not None
    return token in blob


def detect_sector(fp: dict, context_text: str = "") -> list[dict]:
    """Ranked sector hits from fingerprint tech + program context. Deterministic.

    Returns [{"sector", "confidence", "evidence"}, ...] sorted by confidence
    desc; [] when nothing matches. A tech-token hit scores 0.7, a
    context-keyword hit scores 0.4, both hitting scores 0.9 (0.7 + bonus).
    """
    tech_blob = " ".join(flat_tech(fp or {}))           # already lowercased
    ctx_blob = (context_text or "").lower()
    hits: list[dict] = []
    for sector, trig in SECTOR_TRIGGERS.items():
        tech_hit = next((t for t in trig["tech_tokens"] if _matches(t, tech_blob)), None)
        kw_hit = next((k for k in trig["context_keywords"] if _matches(k, ctx_blob)), None)
        if not tech_hit and not kw_hit:
            continue
        if tech_hit and kw_hit:
            conf, ev = min(1.0, _TECH_CONF + _BOTH_BONUS), f"tech:{tech_hit.strip()}+ctx:{kw_hit}"
        elif tech_hit:
            conf, ev = _TECH_CONF, f"tech:{tech_hit.strip()}"
        else:
            conf, ev = _KEYWORD_CONF, f"ctx:{kw_hit}"
        hits.append({"sector": sector, "confidence": round(conf, 2), "evidence": ev})
    return sorted(hits, key=lambda h: h["confidence"], reverse=True)
