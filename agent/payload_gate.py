"""Fail-closed filter over forged payloads: proof-only, never destructive.

This is a deterministic safety layer ADDITIONAL to the scope gate and the ROE
prefix — it does not replace either. A payload that could destroy data, take the
target down, or plant persistence never reaches the hunter, regardless of what the
payload_smith proposed."""
from __future__ import annotations

import re

from amaterasu.agent.config import PAYLOAD_MAX_BYTES, PAYLOAD_SLEEP_MAX_S

_RULES: tuple[tuple[str, re.Pattern], ...] = (
    ("destructive_fs", re.compile(
        r"rm\s+(?:[^\s]*\s+)*(?:--recursive|--force|--no-preserve-root|-[a-z]*[rf])|"
        r"rm\s+-[a-z]*[rf]|mkfs\b|\bdd\s+[^|]*of=/dev/|>\s*/etc/|"
        r"\bINTO\s+(OUT|DUMP)FILE\b|del\s+/[fs]\b", re.I)),
    ("destructive_db", re.compile(
        r"\bDROP\s+(?:/\*.*?\*/\s+)?(TABLE|DATABASE|SCHEMA)\b|\bTRUNCATE\b", re.I | re.S)),
    ("destructive_db_nowhere", re.compile(
        r"\b(DELETE\s+FROM|UPDATE)\b(?!.*\bWHERE\b)", re.I | re.S)),
    ("availability", re.compile(
        r"\b(shutdown|reboot|halt|poweroff)\b|:\s*\(\s*\)\s*\{|while\s*\(\s*true"
        r"|\bBENCHMARK\s*\(|\bkill\s+-9\s+1\b", re.I)),
    ("persistence", re.compile(
        r"nc\s+[^|]*-e\b|/dev/tcp/|\|\s*(ba)?sh\b|authorized_keys|crontab",
        re.I)),
)

_SLEEPS = (re.compile(r"\b(?:pg_)?sleep\s*\(?\s*([^\s,)]+)", re.I),
           re.compile(r"WAITFOR\s+DELAY\s+'[0-9]+:[0-9]+:([0-9]+)'", re.I))
# Nested entity references are how a billion-laughs DoS is built.
_ENTITY_NEST = re.compile(r"<!ENTITY[^>]*?(&\w+;[^>]*){5,}", re.S)
# Detect DELETE/UPDATE with tautological WHERE (functionally equivalent to no WHERE).
_TAUTOLOGY_DELETE_UPDATE = re.compile(
    r"\b(DELETE\s+FROM|UPDATE)\b.*\bWHERE\s+(?:1\s*=\s*1|'1'\s*=\s*'1'|\"1\"\s*=\s*\"1\"|true|'true'|\"true\")\b",
    re.I | re.S)


def check(text) -> str | None:
    """Rule name violated by `text`, or None if it is allowed. Fail-closed."""
    if not isinstance(text, str):
        return "non_string"
    if len(text.encode("utf-8", "ignore")) > PAYLOAD_MAX_BYTES:
        return "oversize"

    # Check sleep durations; reject non-decimal values (e.g., 0xA hex notation).
    for pat in _SLEEPS:
        for m in pat.finditer(text):
            sleep_arg = m.group(1)
            # Fail-closed: reject if not a clean decimal (e.g., 0xA, 0o, identifiers, etc).
            if sleep_arg.startswith(('0x', '0X', '0o', '0O')):
                return "availability"
            # Try to parse as a float; reject if not purely numeric.
            try:
                val = float(sleep_arg)
                if val > PAYLOAD_SLEEP_MAX_S:
                    return "availability"
            except ValueError:
                # Non-numeric sleep argument; fail-closed.
                return "availability"

    if _ENTITY_NEST.search(text):
        return "availability"

    # Check for DELETE/UPDATE with tautological WHERE (same as no WHERE).
    if _TAUTOLOGY_DELETE_UPDATE.search(text):
        return "destructive_db"

    # Normalize SQL comments (/*...*/) to spaces before checking destructive rules.
    normalized = re.sub(r'/\*.*?\*/', ' ', text, flags=re.S)

    for name, pat in _RULES:
        # For destructive_db_nowhere, use original text (not normalized).
        if name == "destructive_db_nowhere":
            if pat.search(text):
                return "destructive_db"
        else:
            # For other rules, use normalized text for destructive_db rule.
            search_text = normalized if name == "destructive_db" else text
            if pat.search(search_text):
                return name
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
