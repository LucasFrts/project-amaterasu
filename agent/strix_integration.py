"""SP-C Task 3.3 — turn a completed strix run's findings into amaterasu
hypotheses, scope-audited, never auto-promoted.

Deliberately conservative: strix's own "fully-verified, 100% sure" claim
(see its `create_vulnerability_report` tool docstring) is exactly the kind
of agent self-assessment amaterasu's own 7-Question Gate exists to not
trust at face value — a native amaterasu hunt candidate only reaches
`sd.add_candidate()` after `evidence.gate()` classifies it off a raw
HTTP request/response pair, a shape strix's structured
title/description/impact/poc_description report does not naturally carry.
Rather than force-fit a synthetic request/response into that pipeline
(risking a confident mis-mapping going straight to "confirmed"), every
strix finding becomes a `sd.add_hypothesis()` entry instead — recorded
for observability, scope-audited, but (per `blackboard.py`'s own
`add_hypothesis` docstring) "never validated or reported" by anything
downstream. That is a deliberately conservative dead end, not a bug: a
strix finding that matters enough to promote needs a real re-verification
mechanism built for it (future work — e.g. feeding its endpoint back into
the hunt worklist for a native, request/response-backed re-probe), not a
confident but unverified guess at its raw HTTP exchange shoehorned through
`evidence.gate()`. Never call `sd.add_candidate()` from this module.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def parse_findings(run_dir: str | Path) -> list[dict[str, Any]]:
    """Read `<run_dir>/vulnerabilities.json` (strix's own structured output —
    see strix's `strix/report/writer.py:write_vulnerabilities`). Fail-open:
    a missing or corrupt file returns [] rather than crashing the phase —
    the rest of the run (native hunt findings) must not be lost over this."""
    path = Path(run_dir) / "vulnerabilities.json"
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    return [f for f in data if isinstance(f, dict) and f.get("id")]


def to_hypothesis(finding: dict[str, Any]) -> tuple[dict, dict]:
    """(cand, gate_result) for `sd.add_hypothesis(cand, gate_result)` — a
    strix finding mapped into amaterasu's shape, never classified as
    `evidence.gate()` would (that needs a raw request/response pair strix
    doesn't produce); the verdict is always "hypothesis", explicitly
    sourced so a reviewer knows it still needs the same re-verification
    any native hypothesis gets, never trusted as strix's own report."""
    vuln_class = finding.get("cwe") or finding.get("title") or "unknown"
    cand = {
        "vuln_class": vuln_class,
        "url": finding.get("endpoint") or finding.get("target") or "",
        "method": finding.get("method"),
        "rationale": "; ".join(
            str(finding.get(k) or "") for k in ("description", "impact") if finding.get(k)
        ),
        "proof_note": finding.get("poc_description") or finding.get("evidence") or "",
        "evidence_source": "strix",
        "severity": finding.get("severity"),
        "confidence": finding.get("confidence"),
        "cve": finding.get("cve"),
        "strix_finding_id": finding.get("id"),
    }
    gate_result = {
        "verdict": "hypothesis",
        "evidence_source": "strix",
        "reason": "strix_finding_pending_reverification",
    }
    return cand, gate_result


def to_surface_lead(finding: dict[str, Any]) -> dict[str, Any]:
    """Map a strix finding into a native hunt SURFACE LEAD (the shape every surface
    producer emits, deduped by (url, param, vuln_class)). Unlike to_hypothesis this
    is destined for the hunt worklist: a native re-hunt re-probes it for a real
    request/response, and ONLY that evidence.gate() result can promote it — the
    strix report itself is never trusted as a candidate. The freeform strix class
    (cwe/title) is coerced to canonical so it routes to the right specialist skill."""
    from amaterasu.agent.vuln_catalog import coerce_vuln_class
    raw_class = finding.get("cwe") or finding.get("title") or "unknown"
    url = finding.get("endpoint") or finding.get("target") or ""
    host = urlsplit(url).hostname or "" if url else ""
    return {
        "url": url,
        "host": host,
        "param": finding.get("param"),
        "vuln_class": coerce_vuln_class(raw_class),
        "method": finding.get("method"),
        "severity": finding.get("severity"),
        "case": "strix",
        "source": "strix",
        "strix_finding_id": finding.get("id"),
        "seed": {
            "vuln_class": coerce_vuln_class(raw_class),
            "signal": "strix finding (needs native re-verification)",
            "evidence": finding.get("poc_description") or finding.get("evidence") or "",
        },
    }


def strix_surface_leads(run_dir: str | Path, scope_gate) -> list[dict[str, Any]]:
    """In-scope strix findings as surface leads (for the hunt worklist). Mirrors
    ingest_strix_run's parse + mandatory scope filter, WITHOUT touching the
    hypothesis writes — the two paths are independent and additive."""
    from amaterasu.agent.scope_gate import scope_audit
    leads = []
    for finding in parse_findings(run_dir):
        try:
            if scope_audit(_finding_scope_text(finding), scope_gate):
                continue                       # out-of-scope PoC text -> never seed
            leads.append(to_surface_lead(finding))
        except Exception:  # noqa: BLE001 — one bad finding must not drop the rest
            continue
    return leads


def _finding_scope_text(finding: dict[str, Any]) -> str:
    """Every text field a PoC could smuggle an out-of-scope host into —
    same defense-in-depth principle as scope_gate.scope_audit's existing
    callers (a PoC touching an out-of-scope host must never be silently
    trusted, even if the agent itself believes it stayed in scope)."""
    parts = [finding.get(k) for k in
            ("target", "endpoint", "poc_script_code", "evidence",
             "technical_analysis", "description")]
    return "\n".join(str(p) for p in parts if p)


def ingest_strix_run(run_dir: str | Path, sd, scope_gate) -> dict[str, int]:
    """Parse `run_dir`'s findings, drop any whose PoC/description touches an
    out-of-scope host (`scope_gate.scope_audit`, mandatory — see the design
    doc's SP-C §5.2 item 4), and add every survivor to `sd` as a hypothesis.
    Returns counts for the caller's own telemetry; never raises on a single
    malformed finding (skips it, counts it under 'skipped')."""
    from amaterasu.agent.scope_gate import scope_audit

    findings = parse_findings(run_dir)
    counts = {"total": len(findings), "promoted": 0, "out_of_scope": 0, "skipped": 0}
    for finding in findings:
        try:
            touched = scope_audit(_finding_scope_text(finding), scope_gate)
            if touched:
                counts["out_of_scope"] += 1
                continue
            cand, gate_result = to_hypothesis(finding)
            sd.add_hypothesis(cand, gate_result)
            counts["promoted"] += 1
        except Exception:  # noqa: BLE001 — one bad finding must not drop the rest
            counts["skipped"] += 1
    return counts
