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
          tool_allowed=None, record: dict | None = None) -> dict | None:
    """Scope-check the lead URL (fail-closed), reserve budget atomically, run the
    first available confirmer, parse its output. Returns a never-auto-confirmed
    candidate dict on evidence, else None. No reserve + no tool call on an
    out-of-scope URL, a denied reservation, or when every confirming tool is
    ROE-denied (`tool_allowed(tool)` False — same policy gate as every other
    orchestrator tool dispatch).

    When `record` (a dict) is passed it is filled on EVERY exit with the drive
    OUTCOME so the caller's subsystem telemetry can tell a scanner that genuinely
    RAN and found nothing (`scanned_clean`) apart from one that never ran at all
    (`no_target`/`roe_denied`/`scope_denied`/`budget_denied`) or broke
    (`error` — a tool raised, or the runner's own gate refused the run with
    ran=False). This is the wiring doctrine's ran-vs-broke signal: a silent
    `fired=False` must never be able to hide a break behind a clean miss."""
    def _rec(outcome: str, *, ran: bool = False, got_evidence: bool = False,
             tools_tried=(), error: str | None = None) -> None:
        if record is None:
            return
        record.update(outcome=outcome, ran=ran, got_evidence=got_evidence,
                      tools_tried=list(tools_tried))
        if error:
            record["error"] = error

    cls = _norm((lead or {}).get("vuln_class"))
    tools = SCANNER_CONFIRM_CLASSES.get(cls)
    url = (lead or {}).get("url") or ""
    if not tools or not url:
        _rec("no_target")
        return None
    if tool_allowed is not None:
        tools = [t for t in tools if tool_allowed(t)]
    if not tools:                           # every confirmer ROE-denied
        _rec("roe_denied")
        return None
    if not scope_gate.allows(url):          # fail-closed: before reserve + run
        _rec("scope_denied")
        return None
    if not try_reserve():                   # budget exhausted / already drove
        _rec("budget_denied")
        return None
    param = (lead or {}).get("param") or ""
    extra = ["-p", param] if param else []
    ran_any = False
    broke = False
    tried: list[str] = []
    for tool in tools:
        tried.append(tool)
        try:
            res = runner_fn(tool, url, extra)
        except Exception as exc:            # tool crashed -> broke, not a clean scan
            broke = True
            _last_err = repr(exc)[:200]
            continue
        # A ToolResult whose OWN scope/confirm/egress gate refused the run
        # (ran=False) is NOT a clean scan — surface it as broke so a runner-side
        # refusal (the exact juice-shop dead path: the runner rejected the
        # loopback-IP URL -> ran=False, zero stdout) can't masquerade as
        # "scanned, no XSS".
        if getattr(res, "ran", True) is False:
            broke = True
            _last_err = (getattr(res, "stderr", "") or "runner refused the run")[:200]
            continue
        ran_any = True
        ev = parse_scanner_output(tool, getattr(res, "stdout", "") or "")
        if ev:
            _rec("found", ran=True, got_evidence=True, tools_tried=tried)
            return {"vuln_class": cls, "url": url, "param": param,
                    "evidence": ev, "confirmed": False, "source": "scanner_drive"}
    if ran_any:
        _rec("scanned_clean", ran=True, tools_tried=tried)
    else:
        _rec("error", ran=False, tools_tried=tried,
             error=locals().get("_last_err") or "no confirmer ran")
    return None
