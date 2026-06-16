"""Deterministic, offline vuln-class + impact-tier tagging."""
from __future__ import annotations

import re

# Each class -> list of case-insensitive regex patterns scanned over the doc text.
VULN_CLASSES: dict[str, list[str]] = {
    "rce": [r"\brce\b", r"remote code execution", r"\bcode execution\b"],
    "command-injection": [r"command injection", r"\bos command\b", r"shell injection"],
    "deserialization": [r"deserializ", r"object injection"],
    "ssrf": [r"\bssrf\b", r"server.?side request forgery"],
    "sqli": [r"\bsqli\b", r"sql injection"],
    "xss": [r"\bxss\b", r"cross.?site scripting"],
    "idor": [r"\bidor\b", r"insecure direct object", r"broken object level"],
    "xxe": [r"\bxxe\b", r"xml external entity"],
    "ssti": [r"\bssti\b", r"server.?side template injection", r"template injection"],
    "lfi": [r"\blfi\b", r"local file inclusion", r"arbitrary file read"],
    "rfi": [r"\brfi\b", r"remote file inclusion"],
    "path-traversal": [r"path traversal", r"directory traversal"],
    "auth-bypass": [r"auth(?:entication)? bypass", r"login bypass"],
    "priv-esc": [r"privilege escalation", r"\bprivesc\b"],
    "csrf": [r"\bcsrf\b", r"cross.?site request forgery"],
    "open-redirect": [r"open redirect"],
    "race-condition": [r"race condition", r"\btoctou\b"],
    "account-takeover": [r"account takeover", r"\bato\b"],
    "info-disclosure": [r"information disclosure", r"sensitive data exposure", r"info leak"],
}

_COMPILED: dict[str, list[re.Pattern]] = {
    cls: [re.compile(p, re.I) for p in pats] for cls, pats in VULN_CLASSES.items()
}

_TIER0 = {"rce", "command-injection", "deserialization"}
_TIER2 = {"ssrf", "sqli", "auth-bypass", "idor", "account-takeover", "xxe", "ssti", "lfi"}


def _scan_classes(text: str) -> list[str]:
    found = [cls for cls, pats in _COMPILED.items()
             if any(p.search(text) for p in pats)]
    return found  # dict insertion order is stable & deterministic


def _impact_tier(classes: list[str], severity: str | None, cvss: float | None) -> int:
    cset = set(classes)
    if _TIER0 & cset:
        return 0
    if severity == "CRITICAL" or (cvss is not None and cvss >= 9.0):
        return 1
    if severity == "HIGH" or (cvss is not None and cvss >= 7.0) or (_TIER2 & cset):
        return 2
    return 3


def tag_document(title: str, body: str, severity: str | None,
                 cvss: float | None, impact_vector: str | None = None) -> tuple[list[str], int]:
    """Return (vuln_class list, impact_tier). Pure; deterministic."""
    text = " ".join(filter(None, [title, body, impact_vector]))
    classes = _scan_classes(text)
    return classes, _impact_tier(classes, severity, cvss)
