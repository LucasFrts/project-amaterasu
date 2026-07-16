from amaterasu.agent import tool_playbook as tp


def test_every_in_scope_tool_has_playbook_with_all_sections():
    for tool in tp.IN_SCOPE_TOOLS:
        secs = tp.playbook_sections(tool)
        missing = [s for s in tp.REQUIRED_SECTIONS if s not in secs or not secs[s].strip()]
        assert not missing, f"{tool}.md missing/empty sections: {missing}"


def test_every_vuln_class_tool_resolves_to_a_playbook():
    for cls, tools in tp.VULN_CLASS_TOOLS.items():
        for t in tools:
            if t in tp.IN_SCOPE_TOOLS:            # shipped tools must have a playbook
                assert tp.load_tool_playbook(t), f"class {cls} tool {t} has no playbook body"


def test_playbooks_for_xss_includes_dalfox_and_chrome():
    got = tp.playbooks_for("xss")
    assert "dalfox" in got and "chrome" in got


def test_playbooks_for_sqli_includes_sqlmap():
    assert "sqlmap" in tp.playbooks_for("sqli")


def test_render_playbooks_none_class_is_empty():
    assert tp.render_playbooks(None) == ""


def test_render_playbooks_respects_char_budget_keeps_when_invoke():
    out = tp.render_playbooks("xss", char_budget=200)
    assert "WHEN" in out and "INVOKE" in out          # highest-priority sections kept
    assert len(out) <= 200 + 400                       # bounded (per-section header slack)


def test_missing_playbook_is_fail_soft():
    assert tp.load_tool_playbook("does_not_exist") == ""


def test_playbook_classes_nonempty():
    assert "xss" in tp.playbook_classes()
