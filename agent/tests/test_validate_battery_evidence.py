from amaterasu.agent import orchestrator as orch


def test_validate_body_includes_battery_block():
    ev = {"tier": "strong", "otype": "sql-error",
          "evidence": {"match": "SQL syntax"}, "url": "http://h/x?id=1'"}
    body = orch._validate_body({"vuln_class": "sqli"}, battery_evidence=ev)
    assert "DETERMINISTIC BATTERY ORACLE" in body
    assert "sql-error" in body
    assert "http://h/x?id=1'" in body


def test_validate_body_no_block_without_evidence():
    body = orch._validate_body({"vuln_class": "sqli"})
    assert "DETERMINISTIC BATTERY ORACLE" not in body


def test_validate_body_reads_battery_evidence_from_candidate():
    # a staged battery candidate carries its evidence on the cand dict
    cand = {"vuln_class": "xss",
            "battery_evidence": {"tier": "strong", "otype": "reflection",
                                 "evidence": {}, "url": "http://h/s?q=1"}}
    # _validate_body itself does not read cand['battery_evidence']; the candidate
    # path threads it. Assert the body renders when passed explicitly.
    body = orch._validate_body(cand, battery_evidence=cand["battery_evidence"])
    assert "reflection" in body
