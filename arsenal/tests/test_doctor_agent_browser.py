from amaterasu.arsenal.runner import agent_browser_status


def test_status_present():
    assert agent_browser_status(lambda: "agent-browser 1.2.3") == \
        "agent-browser: present (agent-browser 1.2.3)"


def test_status_missing_on_error():
    def boom():
        raise FileNotFoundError
    assert "MISSING" in agent_browser_status(boom)


def test_status_missing_on_empty_version():
    assert "MISSING" in agent_browser_status(lambda: "")
