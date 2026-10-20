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


def test_observe_network_reads_resource_timing_via_eval():
    # The pinned agent-browser exposes no passive request-list tool, so observe_network
    # reads the page Resource Timing buffer via agent_browser_eval (a tool that exists).
    resp = {"agent_browser_eval":
            json.dumps([{"url": "https://x/api", "type": "fetch"},
                        {"url": "https://x/app.js", "type": "script"}])}
    sess = FakeABSession(resp)
    b = AgentBrowserBackend(sess)
    rows = b.observe_network()
    assert sess.calls[-1][0] == "agent_browser_eval"            # existing tool, never the dropped one
    assert {r["url"] for r in rows} == {"https://x/api", "https://x/app.js"}
    assert rows[0]["reqid"] == "https://x/api" and rows[0]["method"] == "GET"


def test_observe_network_never_calls_dropped_tool():
    sess = FakeABSession({})
    AgentBrowserBackend(sess).observe_network()
    assert all(name != "agent_browser_network_requests" for name, _ in sess.calls)


def test_observe_network_fails_open_to_empty_on_error():
    class Raiser:
        calls = []
        def call(self, name, args):
            raise RuntimeError("tool not listed by server")
    assert AgentBrowserBackend(Raiser()).observe_network() == []


def test_current_url_uses_get_url_not_snapshot():
    b = AgentBrowserBackend(FakeABSession({"agent_browser_get_url": "https://x/dash"}))
    assert b.current_url() == "https://x/dash"
    assert b._session.calls[-1][0] == "agent_browser_get_url"   # token-cheap (D2/token goal)


def test_get_request_is_best_effort_url_no_tool_call():
    # Resource Timing exposes no per-request headers, and the dropped detail tool
    # would block; get_request returns the URL best-effort and makes NO tool call.
    sess = FakeABSession({})
    b = AgentBrowserBackend(sess)
    assert b.get_request("https://x/api") == {"url": "https://x/api", "headers": {}}
    assert sess.calls == []                                     # never blocks on a dropped tool


def test_click_passes_opaque_ref_as_selector():
    b = AgentBrowserBackend(FakeABSession({}))
    b.click("@e7")
    assert ("agent_browser_click", {"selector": "@e7"}) in b._session.calls
