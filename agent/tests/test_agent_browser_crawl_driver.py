"""Tests for ab_live_driver: maps the crawl driver action contract onto
agent-browser MCP tool calls, verified against
agent/tests/fixtures/agent_browser/mcp_tools_list.json (real tool names/args)."""
from __future__ import annotations

import json

from amaterasu.agent.crawl import ab_live_driver


class FakeABSession:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def call(self, name, args):
        self.calls.append((name, args))
        return self.responses.get(name, "")


def _all_in_scope(url):
    return True


def test_records_action_returns_normalized_rows():
    resp = {"agent_browser_network_requests":
            json.dumps({"data": {"requests": [{"requestId": "req_1", "method": "POST",
                                                "url": "https://x/api", "status": 201}]}})}
    driver = ab_live_driver(FakeABSession(resp), _all_in_scope)
    recs = driver("records")
    assert recs == [{"method": "POST", "url": "https://x/api", "status": 201, "resource": ""}]


def test_routes_action_filters_by_scope_and_uses_include_urls():
    snap = ('- link "a" [ref=e1, url=https://x/home]\n'
            '- link "b" [ref=e2, url=https://evil/x]\n')
    session = FakeABSession({"agent_browser_snapshot": snap})
    driver = ab_live_driver(session, lambda u: "x/home" in u)
    assert driver("routes") == ["https://x/home"]
    assert ("agent_browser_snapshot", {"includeUrls": True}) in session.calls


def test_navigate_and_click_issue_calls():
    s = FakeABSession({})
    driver = ab_live_driver(s, _all_in_scope)
    driver("navigate", "https://x/")
    driver("click", "@e3")
    assert ("agent_browser_open", {"url": "https://x/"}) in s.calls
    assert ("agent_browser_click", {"selector": "@e3"}) in s.calls
