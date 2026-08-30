"""Fail-closed filter over forged payloads: proof-only, never destructive.

This is a deterministic safety layer ADDITIONAL to the scope gate and the ROE
prefix — it does not replace either. A payload that could destroy data, take the
target down, or plant persistence never reaches the hunter, regardless of what the
payload_smith proposed."""
from __future__ import annotations

import re

PAYLOAD_MAX_BYTES = 4096
PAYLOAD_SLEEP_MAX_S = 10

_RULES: tuple[tuple[str, re.Pattern], ...] = (
    ("destructive_fs", re.compile(
        r"rm\s+-[a-z]*[rf]|mkfs\b|\bdd\s+[^|]*of=/dev/|>\s*/etc/|"
        r"\bINTO\s+(OUT|DUMP)FILE\b|del\s+/[fs]\b", re.I)),
    ("destructive_db", re.compile(
        r"\bDROP\s+(TABLE|DATABASE|SCHEMA)\b|\bTRUNCATE\b", re.I)),
    ("destructive_db_nowhere", re.compile(
        r"\b(DELETE\s+FROM|UPDATE)\b(?!.*\bWHERE\b)", re.I | re.S)),
    ("availability", re.compile(
        r"\b(shutdown|reboot|halt|poweroff)\b|:\s*\(\s*\)\s*\{|while\s*\(\s*true"
        r"|\bBENCHMARK\s*\(|\bkill\s+-9\s+1\b", re.I)),
    ("persistence", re.compile(
        r"nc\s+(-\w+\s+)*-e\b|/dev/tcp/|\|\s*(ba)?sh\b|authorized_keys|crontab",
        re.I)),
)

_SLEEPS = (re.compile(r"\b(?:pg_)?sleep\s*\(?\s*(\d+)", re.I),
           re.compile(r"WAITFOR\s+DELAY\s+'[0-9]+:[0-9]+:([0-9]+)'", re.I))
# Nested entity references are how a billion-laughs DoS is built.
_ENTITY_NEST = re.compile(r"<!ENTITY[^>]*?(&\w+;[^>]*){5,}", re.S)


def check(text) -> str | None:
    """Rule name violated by `text`, or None if it is allowed. Fail-closed."""
    if not isinstance(text, str):
        return "non_string"
    if len(text.encode("utf-8", "ignore")) > PAYLOAD_MAX_BYTES:
        return "oversize"
    for pat in _SLEEPS:
        for m in pat.finditer(text):
            if int(m.group(1)) > PAYLOAD_SLEEP_MAX_S:
                return "availability"
    if _ENTITY_NEST.search(text):
        return "availability"
    for name, pat in _RULES:
        if pat.search(text):
            return "destructive_db" if name == "destructive_db_nowhere" else name
    return None


def filter_scenarios(scenarios) -> tuple[list[dict], list[tuple[dict, str]]]:
    """Split scenarios into (allowed, [(scenario, violated_rule), …]).
    Both `payload` and the full `request` are checked."""
    allowed: list[dict] = []
    rejected: list[tuple[dict, str]] = []
    for s in scenarios or []:
        if not isinstance(s, dict):
            rejected.append((s, "non_string"))
            continue
        rule = check(s.get("payload"))
        if rule is None and s.get("request") is not None:
            rule = check(s.get("request"))
        if rule is None:
            allowed.append(s)
        else:
            rejected.append((s, rule))
    return allowed, rejected
