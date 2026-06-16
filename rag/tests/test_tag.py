from amaterasu.rag.tag import tag_document, VULN_CLASSES


def test_rce_classified_tier0():
    classes, tier = tag_document("Some Product RCE", "remote code execution chain", None, None, None)
    assert "rce" in classes
    assert tier == 0


def test_ssrf_high_tier2():
    classes, tier = tag_document("Blind SSRF", "server-side request forgery to file read", None, None, None)
    assert "ssrf" in classes
    assert tier == 2


def test_critical_severity_tier1_without_rce():
    classes, tier = tag_document("Auth issue", "login bypass found", "CRITICAL", 9.8, None)
    assert "auth-bypass" in classes
    assert tier == 1   # CRITICAL but not RCE -> tier 1


def test_watchstack_impact_vector_reused():
    # impact_vector text is scanned just like the body
    classes, tier = tag_document("CVE thing", "patch notes", "HIGH", 7.5,
                                 impact_vector="Privilege Escalation")
    assert "priv-esc" in classes
    assert tier == 2


def test_no_match_empty_tier3():
    classes, tier = tag_document("Boring", "nothing exploitable here", None, None, None)
    assert classes == []
    assert tier == 3


def test_multiple_classes():
    classes, _ = tag_document("Combo", "sql injection leading to rce", None, None, None)
    assert "sqli" in classes and "rce" in classes


def test_dictionary_has_core_classes():
    for cls in ("rce", "ssrf", "sqli", "xss", "idor", "ssti", "lfi"):
        assert cls in VULN_CLASSES
