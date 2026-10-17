"""SP-C Task 3.3: strix findings -> amaterasu hypotheses, scope-audited,
never auto-promoted (see agent/strix_integration.py's module docstring for
why this never calls sd.add_candidate())."""
import json

import pytest

from amaterasu.agent.scope_gate import ScopeGate
from amaterasu.agent.strix_integration import (
    ingest_strix_run,
    parse_findings,
    to_hypothesis,
)

FINDING = {
    "id": "vuln-0001",
    "title": "Reflected XSS on search",
    "description": "The search param reflects unescaped.",
    "impact": "Session hijack via stored payload.",
    "target": "https://app.in-scope.com",
    "endpoint": "/search?q=",
    "method": "GET",
    "severity": "high",
    "confidence": "high",
    "poc_description": "Payload <script>alert(1)</script> reflected verbatim.",
    "poc_script_code": "requests.get('https://app.in-scope.com/search?q=<script>')",
    "evidence": "Response body echoes the raw payload.",
    "cve": None,
    "cwe": "CWE-79",
    "timestamp": "2026-10-17T00:00:00Z",
}


class _FakeSD:
    def __init__(self):
        self.hypotheses = []
        self.candidates = []

    def add_hypothesis(self, cand, gate_result):
        self.hypotheses.append((cand, gate_result))

    def add_candidate(self, cand):
        self.candidates.append(cand)  # must never be called by this module


def test_parse_findings_reads_the_real_schema(tmp_path):
    (tmp_path / "vulnerabilities.json").write_text(json.dumps([FINDING]))
    found = parse_findings(tmp_path)
    assert found == [FINDING]


def test_parse_findings_missing_file_returns_empty(tmp_path):
    assert parse_findings(tmp_path / "nope") == []


def test_parse_findings_corrupt_json_fails_open(tmp_path):
    (tmp_path / "vulnerabilities.json").write_text("{not json")
    assert parse_findings(tmp_path) == []


def test_parse_findings_skips_entries_without_an_id(tmp_path):
    bad = dict(FINDING)
    del bad["id"]
    (tmp_path / "vulnerabilities.json").write_text(json.dumps([FINDING, bad]))
    assert parse_findings(tmp_path) == [FINDING]


def test_to_hypothesis_maps_fields_and_never_claims_confirmed():
    cand, gate_result = to_hypothesis(FINDING)
    assert cand["vuln_class"] == "CWE-79"
    assert cand["url"] == "/search?q="
    assert cand["evidence_source"] == "strix"
    assert cand["strix_finding_id"] == "vuln-0001"
    assert "unescaped" in cand["rationale"]
    assert gate_result["verdict"] == "hypothesis"
    assert gate_result["evidence_source"] == "strix"


def test_ingest_strix_run_adds_in_scope_finding_as_hypothesis_only(tmp_path):
    (tmp_path / "vulnerabilities.json").write_text(json.dumps([FINDING]))
    sd = _FakeSD()
    scope = ScopeGate(in_patterns=["*.in-scope.com"], out_patterns=[])

    counts = ingest_strix_run(tmp_path, sd, scope)

    assert counts == {"total": 1, "promoted": 1, "out_of_scope": 0, "skipped": 0}
    assert len(sd.hypotheses) == 1
    assert sd.candidates == []  # the one invariant this module must never break


def test_ingest_strix_run_drops_a_finding_whose_poc_touches_an_out_of_scope_host(tmp_path):
    leaking = dict(FINDING, poc_script_code="requests.get('https://evil-out-of-scope.net/x')")
    (tmp_path / "vulnerabilities.json").write_text(json.dumps([leaking]))
    sd = _FakeSD()
    scope = ScopeGate(in_patterns=["*.in-scope.com"], out_patterns=[])

    counts = ingest_strix_run(tmp_path, sd, scope)

    assert counts == {"total": 1, "promoted": 0, "out_of_scope": 1, "skipped": 0}
    assert sd.hypotheses == []


def test_ingest_strix_run_one_bad_finding_does_not_drop_the_rest(tmp_path):
    good = FINDING
    bad = dict(FINDING, id="vuln-0002", endpoint=12345)  # malformed, not a string
    (tmp_path / "vulnerabilities.json").write_text(json.dumps([good, bad]))
    sd = _FakeSD()
    scope = ScopeGate(in_patterns=["*.in-scope.com"], out_patterns=[])

    counts = ingest_strix_run(tmp_path, sd, scope)

    assert counts["total"] == 2
    assert counts["promoted"] + counts["skipped"] + counts["out_of_scope"] == 2
    assert counts["promoted"] >= 1  # the good one must still land
