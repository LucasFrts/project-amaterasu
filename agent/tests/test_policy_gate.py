from amaterasu.agent.policy_gate import PolicyGate


def test_allows_tool_is_fail_open_when_nothing_denied():
    gate = PolicyGate(deny_tools=set(), deny_categories=set())
    assert gate.allows_tool("nmap", "probe") is True


def test_allows_tool_denies_explicit_tool_name():
    gate = PolicyGate(deny_tools={"nmap"}, deny_categories=set())
    assert gate.allows_tool("nmap", "probe") is False
    assert gate.allows_tool("naabu", "probe") is True


def test_allows_tool_denies_by_category():
    gate = PolicyGate(deny_tools=set(), deny_categories={"probe"})
    assert gate.allows_tool("nmap", "probe") is False
    assert gate.allows_tool("nmap", "osint") is True


def test_from_reply_parses_structured_extraction():
    reply = {"deny_tools": ["nmap"], "deny_categories": ["osint"]}
    gate = PolicyGate.from_reply(reply)
    assert gate.deny_tools == {"nmap"}
    assert gate.deny_categories == {"osint"}


def test_from_reply_fails_open_on_malformed_reply():
    gate = PolicyGate.from_reply("not a dict")
    assert gate.deny_tools == set()
    assert gate.deny_categories == set()
    assert gate.allows_tool("nmap", "probe") is True


def test_from_reply_fails_open_on_none():
    gate = PolicyGate.from_reply(None)
    assert gate.allows_tool("anything", "any") is True
