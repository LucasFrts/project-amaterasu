from amaterasu.agent.orchestrator import _hunt_body


def test_hunt_body_mentions_arsenal_tools():
    body = _hunt_body({"url": "https://h/", "host": "h", "param": "",
                       "vuln_class": "ssrf", "seed": None, "case": "suspected"})
    assert "mcp__arsenal__" in body
    assert "response" in body and "proof_note" in body


def test_hunt_body_names_the_real_replay_tool():
    """orchestrator.py once told the model to call the bare 'mcp__replay', but the
    MCP bridge only ever registers the fully-qualified 'mcp__<server>__<tool>' —
    the replay MCP server (registry key 'replay') exposes a tool function named
    'replay', so the real callable name is 'mcp__replay__replay'. The bare name
    silently no-ops (0 latency, no match in the tool index) every time the model
    calls it verbatim, which is exactly what happened in a live Ollama/qwen3.5:9b
    Juice Shop run: 15 of 27 failed tool_call events were this exact bare name."""
    body = _hunt_body({"url": "https://h/", "host": "h", "param": "",
                       "vuln_class": "ssrf", "seed": None, "case": "suspected"})
    assert "mcp__replay__replay" in body
    assert "mcp__replay (" not in body
