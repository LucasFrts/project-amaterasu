from amaterasu.agent.vuln_catalog import normalize_vuln_class, CANONICAL_CLASSES


def test_named_duplicates_collapse():
    assert normalize_vuln_class("sql-injection") == "sqli"
    assert normalize_vuln_class("sqli") == "sqli"
    assert normalize_vuln_class("rce-injection") == "rce"
    assert normalize_vuln_class("rce") == "rce"


def test_class_collapsing_aliases_follow_skill_aliases():
    # broken-access-control already resolves to the auth-bypass skill; the class
    # must collapse the same way so state/scorecard don't split it.
    assert normalize_vuln_class("broken-access-control") == "auth-bypass"
    assert normalize_vuln_class("broken-auth") == "auth-bypass"


def test_idempotent_and_case_insensitive():
    for c in ("SQLi", "  sql-injection ", "XSS"):
        once = normalize_vuln_class(c)
        assert normalize_vuln_class(once) == once


def test_unknown_passthrough_lowercased():
    assert normalize_vuln_class("Some-New-Class") == "some-new-class"


def test_every_canonical_is_stable():
    for c in CANONICAL_CLASSES:
        assert normalize_vuln_class(c) == c
