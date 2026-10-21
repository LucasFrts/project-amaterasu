"""Change 1: the hunt body carries the TOOL PLAYBOOKS section (tool_playbook.render_playbooks),
so a detected lead is handed the class's confirming-tool recipe, not just a name."""
from amaterasu.agent import payload_gate
from amaterasu.agent.orchestrator import _hunt_body

_DESTRUCTIVE = ("DROP ", "rm -", "shutdown")


def _body(vuln_class):
    return _hunt_body({"url": "https://h/", "host": "h", "param": "q",
                       "vuln_class": vuln_class, "seed": None, "case": "suspected"})


def test_xss_body_carries_chrome_execution_playbook():
    body = _body("xss")
    assert "# TOOL PLAYBOOKS" in body
    assert "## chrome" in body
    assert "evaluate_script" in body
    assert "observed execution" in body


def test_sqli_body_carries_sqlmap_playbook_not_chrome():
    body = _body("sqli")
    assert "## sqlmap" in body
    assert "## chrome" not in body


def test_class_without_playbook_adds_no_section_and_does_not_raise():
    body = _body("business-logic")
    assert "# TOOL PLAYBOOKS" not in body
    assert "## chrome" not in body
    assert isinstance(body, str) and len(body) > 0


def test_playbook_section_contains_no_destructive_tokens():
    section = _body("xss")
    section = section[section.index("# TOOL PLAYBOOKS"):]
    for tok in _DESTRUCTIVE:
        assert tok not in section, tok


def test_xss_marker_payload_named_in_playbook_passes_gate():
    # The chrome playbook names a document.title marker; it must be non-destructive.
    marker = "<img src=x onerror=\"document.title='XSSF_ab12cd'\">"
    assert payload_gate.check(marker) is None
