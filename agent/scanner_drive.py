"""Fix A — deterministic scanner drive (lead-quality spec).

Sibling of impact_validation.py: pure, injectable deps, no global state. When a
hunt lead in a scanner-backed injection class REACHED surface but the LLM returned
no candidate, deterministically run the read-only XSS confirmer (dalfox/xsstrike)
via the scope-gated runner and synthesize a candidate carrying the scanner's
evidence. NEVER auto-confirms — the 7-Q gate still owns promote (exactly like
impact_validation injects replay evidence). sqli/nosqli are deliberately NOT here:
sqlmap is aggressive and stays LLM-driven / human --confirm.
"""
from __future__ import annotations

import re
import threading

from amaterasu.agent.vuln_catalog import normalize_vuln_class

# class -> ordered confirming tools (first available wins). Read-only XSS scanners
# only; both are aggressive:False in the arsenal EXPOSED allowlist.
SCANNER_CONFIRM_CLASSES: dict[str, list[str]] = {
    "xss": ["dalfox", "xsstrike"],
    "dom-xss": ["dalfox"],
}

# A lead whose class needs a concrete param before a scanner can target it. dom-xss
# can be driven on a route alone, so it is exempt from the param precondition.
_PARAM_REQUIRED = frozenset({"xss"})

_POC_MARKERS = ("[POC]", "[V]", "[G]")
# Encoded-reflection markers — correct output encoding, NOT execution. Their
# presence (with no raw unencoded breakout) downgrades a line to non-evidence.
_ENCODED = ("&lt;", "&gt;", "&quot;", "%3c", "%3e", "%22")
_URL_RE = re.compile(r"https?://\S+")


def _norm(cls) -> str:
    try:
        return normalize_vuln_class(cls)
    except Exception:
        return str(cls or "").strip().lower()


def _has_confirmed_candidate(verdict: dict) -> bool:
    for c in (verdict or {}).get("candidates", []) or []:
        if isinstance(c, dict) and c.get("confirmed"):
            return True
    return bool((verdict or {}).get("confirmed"))


def should_drive(lead: dict, verdict: dict, *, has_budget: bool) -> bool:
    """True iff the lead is a scanner-backed class, surface was reached, no
    candidate was confirmed, the param precondition holds, and budget remains."""
    if not has_budget:
        return False
    cls = _norm((lead or {}).get("vuln_class"))
    if cls not in SCANNER_CONFIRM_CLASSES:
        return False
    if (verdict or {}).get("surface_reached") is not True:
        return False
    if _has_confirmed_candidate(verdict):
        return False
    if cls in _PARAM_REQUIRED and not (lead or {}).get("param"):
        return False
    return True


def parse_scanner_output(tool: str, stdout: str) -> dict | None:
    """Parse dalfox/xsstrike stdout for a reflected-context / PoC line. Returns a
    compact evidence dict or None. A line whose only reflection is HTML/URL-encoded
    is NOT evidence (correct output encoding, not XSS)."""
    for raw in (stdout or "").splitlines():
        line = raw.strip()
        if not any(m in line for m in _POC_MARKERS):
            continue
        low = line.lower()
        # encoded-only reflection with no raw breakout char -> downgrade
        if any(e in low for e in _ENCODED) and "<" not in line:
            continue
        url_m = _URL_RE.search(line)
        param_m = re.search(r"param[=:]\s*(\S+)", line)
        return {
            "tool": tool,
            "verified": "[V]" in line,
            "url": url_m.group(0) if url_m else "",
            "param": param_m.group(1) if param_m else "",
            "context": "reflected",
            "raw_excerpt": line[:300],
        }
    return None


def make_reserver(budget: int):
    """Thread-safe scanner-drive budget shared across the concurrent hunt wave.
    Returns (has_budget, reserve): `reserve(lead_key)` atomically refuses once the
    bounded total is spent OR the lead already drove (one drive per lead), so a
    race can neither double-spend nor exceed the cap."""
    state = {"n": max(0, int(budget or 0))}
    lock = threading.Lock()
    driven: set = set()

    def has_budget() -> bool:
        with lock:
            return state["n"] > 0

    def reserve(lead_key) -> bool:
        with lock:
            if state["n"] <= 0 or lead_key in driven:
                return False
            driven.add(lead_key)
            state["n"] -= 1
            return True

    return has_budget, reserve


def drive(lead: dict, *, scope_gate, runner_fn, try_reserve,
          tool_allowed=None) -> dict | None:
    """Scope-check the lead URL (fail-closed), reserve budget atomically, run the
    first available confirmer, parse its output. Returns a never-auto-confirmed
    candidate dict on evidence, else None. No reserve + no tool call on an
    out-of-scope URL, a denied reservation, or when every confirming tool is
    ROE-denied (`tool_allowed(tool)` False — same policy gate as every other
    orchestrator tool dispatch)."""
    cls = _norm((lead or {}).get("vuln_class"))
    tools = SCANNER_CONFIRM_CLASSES.get(cls)
    url = (lead or {}).get("url") or ""
    if not tools or not url:
        return None
    if tool_allowed is not None:
        tools = [t for t in tools if tool_allowed(t)]
    if not tools:                           # every confirmer ROE-denied
        return None
    if not scope_gate.allows(url):          # fail-closed: before reserve + run
        return None
    if not try_reserve():                   # budget exhausted / already drove
        return None
    param = (lead or {}).get("param") or ""
    extra = ["-p", param] if param else []
    for tool in tools:
        try:
            res = runner_fn(tool, url, extra)
        except Exception:
            continue
        ev = parse_scanner_output(tool, getattr(res, "stdout", "") or "")
        if ev:
            return {"vuln_class": cls, "url": url, "param": param,
                    "evidence": ev, "confirmed": False, "source": "scanner_drive"}
    return None
