"""Spec 4 Task 4 — folded Spec-3 minors: _dedup_seen helper + unhunted excludes always_on."""
from amaterasu.agent import orchestrator as orch


def test_dedup_seen_keys_url_param_vulnclass():
    items = [
        {"url": "http://h/a", "param": "q", "vuln_class": "sqli"},
        {"url": "http://h/a", "param": "q", "vuln_class": "sqli"},   # dup
        {"url": "http://h/b", "param": "", "vuln_class": "xss"},
    ]
    seen = orch._dedup_seen(items)
    assert seen == {("http://h/a", "q", "sqli"), ("http://h/b", "", "xss")}


def test_dedup_seen_tolerates_missing_fields():
    assert orch._dedup_seen([{}]) == {("", "", "")}
