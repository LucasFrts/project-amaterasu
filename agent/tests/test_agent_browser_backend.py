import json

from amaterasu.agent.browser_backend import AgentBrowserBackend, BrowserBackend


class FakeABSession:
    def __init__(self, responses):
        self.responses = responses     # dict tool_name -> text
        self.calls = []

    def call(self, name, args):
        self.calls.append((name, args))
        return self.responses.get(name, "")


def test_backend_satisfies_protocol():
    b = AgentBrowserBackend(FakeABSession({}))
    # BrowserBackend is a plain (non-runtime_checkable) Protocol, so isinstance()
    # would raise TypeError; verify structural conformance by hand instead.
    for name in ("observe_network", "get_request", "snapshot_dom", "current_url",
                 "navigate", "click", "evaluate", "close"):
        assert callable(getattr(b, name, None)), f"missing/non-callable: {name}"


def test_observe_network_parses_rows():
    resp = {"agent_browser_network_requests":
            json.dumps({"data": {"requests": [{"requestId": "req_1", "method": "GET",
                                                "url": "https://x/api", "status": 200}]}})}
    b = AgentBrowserBackend(FakeABSession(resp))
    rows = b.observe_network()
    assert rows == [{"reqid": "req_1", "method": "GET", "url": "https://x/api", "status": 200}]


def test_current_url_uses_get_url_not_snapshot():
    b = AgentBrowserBackend(FakeABSession({"agent_browser_get_url": "https://x/dash"}))
    assert b.current_url() == "https://x/dash"
    assert b._session.calls[-1][0] == "agent_browser_get_url"   # token-cheap (D2/token goal)


def test_get_request_passes_request_id_key():
    b = AgentBrowserBackend(FakeABSession({}))
    b.get_request("req_1")
    name, args = b._session.calls[-1]
    assert name == "agent_browser_network_request"
    assert args == {"requestId": "req_1"}


def test_click_passes_opaque_ref_as_selector():
    b = AgentBrowserBackend(FakeABSession({}))
    b.click("@e7")
    assert ("agent_browser_click", {"selector": "@e7"}) in b._session.calls
