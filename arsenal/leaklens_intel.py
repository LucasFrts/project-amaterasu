"""Parse leaklens `--format json` output (a JSON array of types.Match) into the
secret-finding surface amaterasu consumes. Pure + tolerant: malformed or empty
input yields an empty surface (the runner already reports exit code/stderr).

Source: leaklens (Apache-2.0, github.com/dinosn/leaklens), pkg/types/match.go.
"""
from __future__ import annotations

import json

# leaklens validation_result.Status values that mean the secret is live.
_ACTIVE_STATUSES = {"active", "confirmed", "valid"}


def parse_secret_findings(stdout: str) -> list[dict]:
    if not stdout or not stdout.strip():
        return []
    try:
        matches = json.loads(stdout)
    except (json.JSONDecodeError, ValueError):
        return []
    if not isinstance(matches, list):
        return []

    findings: list[dict] = []
    for m in matches:
        if not isinstance(m, dict):
            continue
        rule_id = m.get("RuleID")
        rule_name = m.get("RuleName")
        if not rule_id or not rule_name:
            continue
        vr = m.get("validation_result") or {}
        status = str(vr.get("Status", "")).lower() if isinstance(vr, dict) else ""
        findings.append({
            "rule_id": rule_id,
            "rule_name": rule_name,
            "validated": status in _ACTIVE_STATUSES,
        })
    return findings
