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


def test_recommended_tool_run_it_line_present_without_technique_kb_match(monkeypatch):
    """Change 1b: the run-it directive must not depend on a Technique-KB match. The KB
    block is forced empty here (xss with a bare fingerprint otherwise matches the KB);
    the EXPOSED scanners for the class must still be named as a run-it directive."""
    from amaterasu.agent import technique_kb as tkb
    monkeypatch.setattr(tkb, "render_technique_block", lambda _m: "")
    body = _hunt_body({"url": "https://h/", "host": "h", "param": "q",
                       "vuln_class": "xss", "seed": None, "case": "suspected"})
    assert "RECOMMENDED TOOL (run it)" in body
    assert "dalfox" in body
