from amaterasu.agent.copilot import select_backend
from amaterasu.agent.browser_backend import AgentBrowserBackend, CDPBackend


class Fake:
    def call(self, name, args):
        return ""


def test_select_agent_browser_backend():
    assert isinstance(select_backend("agent-browser", Fake()), AgentBrowserBackend)


def test_select_chrome_devtools_backend():
    assert isinstance(select_backend("chrome-devtools", Fake()), CDPBackend)
