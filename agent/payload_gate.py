"""Fail-closed filter over forged payloads: proof-only, never destructive.

This is a deterministic safety layer ADDITIONAL to the scope gate and the ROE
prefix — it does not replace either. A payload that could destroy data, take the
target down, or plant persistence never reaches the hunter, regardless of what the
payload_smith proposed."""
from __future__ import annotations

import html
import re
from urllib.parse import unquote

from amaterasu.agent.config import PAYLOAD_MAX_BYTES, PAYLOAD_SLEEP_MAX_S

_RULES: tuple[tuple[str, re.Pattern], ...] = (
    ("destructive_fs", re.compile(
        r"rm\s+(?:[^\s]*\s+)*(?:--recursive|--force|--no-preserve-root|-[a-z]*[rf])|"
        r"rm\s+-[a-z]*[rf]|mkfs\b|\bdd\s+[^|]*of=/dev/|>\s*/etc/|"
        r"\bINTO\s+(OUT|DUMP)FILE\b|del\s+/[fs]\b", re.I)),
    # SQL WRITE VERBS ARE DENIED UNCONDITIONALLY. No non-destructive SQLi PROOF
    # needs one — union / boolean / timing oracles cover every proof case — so a
    # "safe-looking" WHERE clause buys nothing and regex tautology detection can
    # never be completed (`WHERE 2=2`, `WHERE id>0`, …).
    ("destructive_db", re.compile(
        r"\b(?:DELETE\s+FROM|UPDATE|DROP|TRUNCATE|INSERT\s+(?:INTO|IGNORE|SET))\b",
        re.I | re.S)),
    ("availability", re.compile(
        r"\b(shutdown|reboot|halt|poweroff)\b|:\s*\(\s*\)\s*\{|while\s*\(\s*true"
        r"|\bBENCHMARK\s*\(|\bkill\s+-9\s+1\b", re.I)),
    ("persistence", re.compile(
        r"nc\s+[^|]*-e\b|/dev/tcp/|\|\s*(ba)?sh\b|authorized_keys|crontab",
        re.I)),
)

_SLEEPS = (re.compile(r"\b(?:pg_)?sleep\s*\(?\s*([^\s,)]+)", re.I),
           re.compile(r"WAITFOR\s+DELAY\s+'[0-9]+:[0-9]+:([0-9]+)'", re.I))
# Leading decimal run of a captured sleep argument: `5;`, `5;id`, `5"}` are all a
# 5-second timing oracle — the canonical, non-destructive command-injection proof.
_LEADING_NUM = re.compile(r"\d+(?:\.\d+)?")
# Nested entity references are how a billion-laughs DoS is built.
_ENTITY_NEST = re.compile(r"<!ENTITY[^>]*?(&\w+;[^>]*){5,}", re.S)
_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_UNI_ESC = re.compile(r"\\u([0-9a-fA-F]{4})")


def _unicode_unescape(text: str) -> str:
    return _UNI_ESC.sub(lambda m: chr(int(m.group(1), 16)), text)


def _forms(text: str) -> list[str]:
    """The payload as the TARGET may see it: the literal text plus each decoding.

    The payload_smith is a second encoding source the code-side mutators do not
    control, so `DROP%20TABLE` / `&#x44;ROP` / `\\u0044ROP` / `DR/**/OP` must all be
    matched. Comment stripping is done BOTH ways — with and without a substituted
    space — because `DR/**/OP` collapses to `DROP` only without one."""
    decoded = [text]
    for fn in (unquote, lambda t: unquote(unquote(t)), html.unescape,
               _unicode_unescape):
        try:
            v = fn(text)
        except Exception:            # a decoder must never break the gate
            continue
        if v not in decoded:
            decoded.append(v)
    out: list[str] = []
    for form in decoded:
        for v in (form, _COMMENT.sub(" ", form), _COMMENT.sub("", form)):
            if v not in out:
                out.append(v)
    return out


def _check_form(text: str) -> str | None:
    for pat in _SLEEPS:
        for m in pat.finditer(text):
            arg = m.group(1)
            # Non-decimal literals (0xA, 0o12) hide a DoS-length sleep.
            if arg[:2].lower() in ("0x", "0o"):
                return "availability"
            num = _LEADING_NUM.match(arg)
            if num and float(num.group(0)) > PAYLOAD_SLEEP_MAX_S:
                return "availability"
    if _ENTITY_NEST.search(text):
        return "availability"
    for name, pat in _RULES:
        if pat.search(text):
            return name
    return None


def check(text) -> str | None:
    """Rule name violated by `text`, or None if it is allowed. Fail-closed."""
    if not isinstance(text, str):
        return "non_string"
    if len(text.encode("utf-8", "ignore")) > PAYLOAD_MAX_BYTES:
        return "oversize"
    for form in _forms(text):
        rule = _check_form(form)
        if rule:
            return rule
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
