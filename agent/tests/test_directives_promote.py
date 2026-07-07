from amaterasu.agent.orchestrator import apply_directive_to_suspected


def test_promotes_existing_capped_class_to_front():
    suspected = [
        {"vuln_class": "info-disclosure", "confidence": 0.85},
        {"vuln_class": "actuator-exposure", "confidence": 0.75},
        {"vuln_class": "wordpress", "confidence": 0.55},
        {"vuln_class": "idor", "confidence": 0.4},          # capped (index 3, past top-3)
    ]
    out = apply_directive_to_suspected(suspected, "idor", "check REST user IDs")
    assert out[0]["vuln_class"] == "idor"
    assert out[0]["confidence"] == 1.0
    assert out[0]["source"] == "directive"
    # idor appears exactly once (promoted, not duplicated)
    assert [s["vuln_class"] for s in out].count("idor") == 1
    assert len(out) == len(suspected)


def test_inserts_new_class_at_front():
    suspected = [{"vuln_class": "xss", "confidence": 0.5}]
    out = apply_directive_to_suspected(suspected, "ssti", None)
    assert out[0]["vuln_class"] == "ssti"
    assert out[0]["confidence"] == 1.0
    assert [s["vuln_class"] for s in out] == ["ssti", "xss"]
