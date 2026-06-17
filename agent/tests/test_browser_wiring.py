from amaterasu.agent.provider import DEFAULT_ALLOWED


def test_default_allowed_includes_browser_use():
    assert any("tooling/browser-use/run.sh" in t for t in DEFAULT_ALLOWED)


def test_default_allowed_keeps_core_hands():
    # the A4b hands must still be present (no regression)
    assert "mcp__rag__rag_search" in DEFAULT_ALLOWED
    assert "mcp__burp__*" in DEFAULT_ALLOWED
    assert any(t.startswith("Bash(curl") for t in DEFAULT_ALLOWED)
