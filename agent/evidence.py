"""Deterministic evidence gate: a hunt candidate is promoted only if it carries a
real, in-scope sent request. Otherwise it is demoted to a logged hypothesis — never
validated, never reported. Hybrid verification: self-reported request/response is
accepted (tagged `self`) unless a proof-check is wired and disagrees."""
from __future__ import annotations

import re
from typing import Callable, Optional
from urllib.parse import urlparse

_HOST_HDR = re.compile(r"^host:\s*(.+)$", re.I | re.M)
_REQ_LINE = re.compile(r"^[A-Z]+\s+(\S+)", re.M)


# A hunter sometimes emits its own negative conclusion as a candidate — one run
# promoted `unauthenticated_file_upload_dead_lead`, which then cost a validate turn
# (and a forced senior consult) to reject. Matched on the CLASS LABEL only: it is a
# short, machine-ish field, so a phrase there is a declaration, not prose. Phrases,
# never bare words — "auth-bypass" and "waf bypass" must keep promoting.
_DEAD_DECLARATIONS = (
    "dead_lead", "dead-lead", "dead lead",
    "not vulnerable", "no vulnerability", "not exploitable",
    "false positive", "no finding", "not a finding",
)


def declares_itself_dead(cand: dict) -> bool:
    """True when the candidate's own class label says it is not a finding."""
    label = str(cand.get("vuln_class") or "").strip().lower()
    return any(d in label for d in _DEAD_DECLARATIONS)


def has_probe_evidence(cand: dict) -> bool:
    return bool(str(cand.get("request", "")).strip()
                and str(cand.get("response", "")).strip())


def request_host(cand: dict) -> Optional[str]:
    """Best-effort host of the candidate's claimed request: Host: header first,
    then an absolute-URL request line. None if neither is present."""
    req = str(cand.get("request", ""))
    m = _HOST_HDR.search(req)
    if m:
        return m.group(1).strip().split("@")[-1].split(":")[0] or None
    m = _REQ_LINE.search(req)
    if m and "//" in m.group(1):
        netloc = urlparse(m.group(1)).netloc
        return netloc.split("@")[-1].split(":")[0] or None
    return None


def gate(cand: dict, in_scope_host: Callable[[str], bool], *,
         proof_check: Optional[Callable[[dict], Optional[bool]]] = None) -> dict:
    """Classify a candidate. Fail-closed: no in-scope attached probe → hypothesis.
    When proof_check is supplied (impact-class), a provably-absent marker demotes;
    an indeterminate check falls back to accepting the self-report."""
    def out(verdict, source, reason):
        return {"verdict": verdict, "evidence_source": source, "reason": reason}

    if declares_itself_dead(cand):
        return out("hypothesis", "none", "self_declared_dead")
    if not has_probe_evidence(cand):
        return out("hypothesis", "none", "no_probe")
    host = request_host(cand)
    if not host or not in_scope_host(host):
        return out("hypothesis", "none", "out_of_scope_probe")
    ev_tool = str(cand.get("evidence_tool") or "").strip()
    def _src(default):   # arsenal provenance wins as a LABEL; verdict logic unchanged
        return f"arsenal:{ev_tool}" if ev_tool else default
    if proof_check is not None:
        try:
            verdict = proof_check(cand)
        except Exception:
            verdict = None      # check errored → don't fail the hunt
        if verdict is True:
            return out("candidate", _src("proof"), "")
        if verdict is False:
            return out("hypothesis", "self", "unverified_vs_proof")
        # None → indeterminate; accept self-report below
    return out("candidate", _src("self"), "")
