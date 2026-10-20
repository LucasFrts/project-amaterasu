"""KB vs challenge-category coverage — an informational eval gate, NOT an answer key.

Measures the fraction of the vuln-classes a benchmark exercises for which the
generic Technique KB holds at least one entry. It never maps a challenge to a
solution; it only asks "does the KB know this class at all". Pure function.
"""
from __future__ import annotations

from amaterasu.agent.technique_kb import coerce_vuln_class

# Regression floor over KEY_CLASSES once the swarm filled the corpus (achieved 1.0).
COVERAGE_THRESHOLD = 0.75

# The impact/converter + common classes the KB must keep covering.
KEY_CLASSES = [
    "sqli", "xss", "idor", "auth-bypass", "account-takeover", "ssrf", "rce",
    "ssti", "xxe", "nosqli", "command-injection", "deserialization", "jwt",
    "lfi", "open-redirect", "cors", "csrf", "host-header", "info-disclosure",
    "race-condition", "security-misconfig", "file-upload",
]


def coverage(kb: list[dict], challenge_classes: list[str]) -> float:
    """Fraction of distinct `challenge_classes` that have >=1 KB entry of that
    (coerced) class. Empty class list -> 0.0 (no divide-by-zero)."""
    wanted = {coerce_vuln_class(c) for c in (challenge_classes or []) if coerce_vuln_class(c)}
    if not wanted:
        return 0.0
    have = {coerce_vuln_class(str(e.get("vuln_class") or "")) for e in (kb or [])}
    return len(wanted & have) / len(wanted)
