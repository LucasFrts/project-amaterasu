"""Deterministic finding dedup gate.

A single underlying vulnerability was being promoted to `confirmed` several times
under sibling class labels for the SAME endpoint, each counting as a separate false
positive. This collapses a new candidate whose (class-family, endpoint-path) signature
already appears among the confirmed findings. Pure, generic — no target coupling.
"""
from __future__ import annotations

import re

from amaterasu.agent.vuln_catalog import normalize_vuln_class

# Sibling classes that describe the same underlying issue when they land on the same
# endpoint. A class not listed here forms its own single-member family, so only an
# exact same-class + same-endpoint pair dedups (csrf, xss, business-logic, …).
_FAMILY: dict[str, str] = {
    "sqli": "injection", "nosqli": "injection", "command-injection": "injection",
    "rce": "injection", "ssti": "injection", "xxe": "injection",
    "deserialization": "injection", "ssrf": "injection",
    "auth-bypass": "access", "idor": "access", "account-takeover": "access",
    "mfa-bypass": "access",
    "info-disclosure": "disclosure", "security-misconfig": "disclosure",
    "lfi": "disclosure", "path-traversal": "disclosure", "cors": "disclosure",
    "host-header": "disclosure",
}

_METHOD_PATH = re.compile(r"\b[A-Z]{3,7}\s+(?:https?://[^/\s]+)?(/[^\s?]*)")


def canonical_finding_class(vc: str) -> str:
    """Canonical class for a finding: vuln_catalog aliases + generic normalizations
    (underscores→hyphens, de-pluralize when the singular is a known canonical class)."""
    from amaterasu.agent import vuln_catalog
    t = normalize_vuln_class(str(vc or "").replace("_", "-"))
    if t.endswith("s") and t[:-1] in vuln_catalog.CANONICAL_CLASSES:
        t = normalize_vuln_class(t[:-1])
    return t


def finding_endpoint(cand: dict) -> str:
    """Method-path of the finding's PoC request (query dropped, trailing slash trimmed).
    Falls back to the candidate url. '' when nothing parseable."""
    text = str(cand.get("poc") or "") + " " + str(cand.get("url") or "")
    m = _METHOD_PATH.search(text)
    path = m.group(1) if m else ""
    if not path:                                   # url without a request line
        u = str(cand.get("url") or "")
        path = ("/" + u.split("//", 1)[-1].split("/", 1)[1]) if "//" in u and "/" in u.split("//", 1)[-1] else ""
        path = path.split("?")[0]
    path = path.split("?")[0]
    return path[:-1] if len(path) > 1 and path.endswith("/") else path


def finding_signature(cand: dict) -> tuple[str, str]:
    cls = canonical_finding_class(cand.get("vuln_class", ""))
    family = _FAMILY.get(cls, cls)
    return (family, finding_endpoint(cand))


def is_duplicate_finding(cand: dict, confirmed: list[dict]) -> bool:
    """True when `cand` shares a (family, endpoint) signature with an already-confirmed
    finding — a duplicate promotion. A signature with an empty endpoint never dedups
    (too coarse to be sure), so a finding with no parseable endpoint always promotes."""
    sig = finding_signature(cand)
    if not sig[1]:
        return False
    return any(finding_signature(c) == sig for c in confirmed or [])
