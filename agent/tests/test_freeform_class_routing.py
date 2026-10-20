"""The coerce fix must reach the three real routing/tool sites so an
editorialized lead class loads the right specialist skill and class toolchain."""
from amaterasu.agent import personas, routing_gate, tool_playbook


def test_skill_dir_for_freeform_sqli():
    assert personas.skill_dir_for("sqli (union-based, sqlite — escalate ...)") == "sqli-hunting"


def test_skill_dir_for_freeform_xss():
    assert personas.skill_dir_for("reflected xss / log injection / ssrf via log endpoint") == "xss-hunting"


def test_routing_gate_freeform_sqli_has_specialist():
    r = routing_gate.resolve("sqli (union-based, sqlite — escalate ...)")
    assert r.specialist is True
    assert r.vuln_class == "sqli"


def test_tool_playbook_biases_xss_tools_for_freeform_class():
    # dalfox/xsstrike are the xss-class biased tools; without coerce the freeform
    # key missed VULN_CLASS_TOOLS["xss"] and the xss toolchain was never surfaced.
    biased = tool_playbook.biased_tools("reflected xss / log injection / ssrf via log endpoint")
    assert "dalfox" in biased and "xsstrike" in biased


def test_tool_playbook_biased_tools_clean_class():
    assert tool_playbook.biased_tools("sqli") == {"sqlmap"}
