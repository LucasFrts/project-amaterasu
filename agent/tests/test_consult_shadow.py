import json
from amaterasu.agent.consult_shadow import (
    parse_stream_json, thoughts_to_text, build_command, SHADOW_ALLOWED)


def _stream(*objs):
    return "\n".join(json.dumps(o) for o in objs) + "\n"


def test_parse_stream_json_collects_thinking_and_result():
    raw = _stream(
        {"type": "system", "subtype": "init"},
        {"type": "assistant", "message": {"content": [
            {"type": "thinking", "thinking": "the url param looks server-side"},
            {"type": "text", "text": "checking metadata"}]}},
        {"type": "assistant", "message": {"content": [
            {"type": "thinking", "thinking": "confirm with 169.254.169.254"}]}},
        {"type": "result", "subtype": "success", "is_error": False,
         "result": "```json\n{\"assessment\": \"likely ssrf\"}\n```",
         "total_cost_usd": 0.12},
    )
    out = parse_stream_json(raw)
    assert "server-side" in out["reasoning"]
    assert "169.254.169.254" in out["reasoning"]
    assert "likely ssrf" in out["result"]
    assert out["cost_usd"] == 0.12
    assert out["is_error"] is False


def test_parse_stream_json_error_result():
    raw = _stream({"type": "result", "subtype": "error_max_turns",
                   "is_error": True, "result": "", "total_cost_usd": 0.0})
    out = parse_stream_json(raw)
    assert out["is_error"] is True
    assert out["result"] == ""


def test_parse_stream_json_tolerates_junk_lines():
    raw = "not json\n" + _stream(
        {"type": "result", "subtype": "success", "is_error": False,
         "result": "hi", "total_cost_usd": None})
    out = parse_stream_json(raw)
    assert out["result"] == "hi"
    assert out["cost_usd"] is None


def test_thoughts_to_text_flattens_deepseek_sink():
    thoughts = [
        {"text": "probing", "reasoning": "idor smell on /orders/{id}",
         "tool_calls": [{"name": "rag_search", "args": "{}"}]},
        {"text": "", "reasoning": "owner token differs", "tool_calls": []},
    ]
    txt = thoughts_to_text(thoughts)
    assert "idor smell" in txt
    assert "owner token differs" in txt
    assert thoughts_to_text(None) == ""
    assert thoughts_to_text([]) == ""


def test_build_command_is_readonly_stream_json():
    cmd = build_command("do the thing", model="claude-fable-5",
                        mcp_config="/tmp/mcp.json",
                        allowed_tools=SHADOW_ALLOWED, max_turns=30)
    assert cmd[:2] == ["claude", "-p"]
    assert "do the thing" in cmd
    assert "--model" in cmd and "claude-fable-5" in cmd
    assert "stream-json" in cmd
    assert "--verbose" in cmd
    assert "--mcp-config" in cmd and "/tmp/mcp.json" in cmd
    # read-only allowlist — no attack tools
    joined = ",".join(SHADOW_ALLOWED)
    assert "rag_search" in joined
    assert "dalfox" not in joined and "sqlmap" not in joined


from amaterasu.agent.consult_shadow import run_fable_senior


def _ok_stream():
    import json as _j
    return "\n".join(_j.dumps(o) for o in [
        {"type": "assistant", "message": {"content": [
            {"type": "thinking", "thinking": "reflected param, try metadata"}]}},
        {"type": "result", "subtype": "success", "is_error": False,
         "result": "```json\n{\"assessment\": \"real\", \"confidence\": 0.7}\n```",
         "total_cost_usd": 0.09},
    ]) + "\n"


def test_run_fable_senior_ok():
    seen = {}
    def fake_run(body, *, model, mcp_config, allowed_tools, max_turns, timeout):
        seen["model"] = model
        return _ok_stream()
    out = run_fable_senior("consult body", model="claude-fable-5",
                           mcp_config="/tmp/m.json", allowed_tools=["x"],
                           in_scope=["t.com"], run_fn=fake_run)
    assert out["status"] == "ok"
    assert out["advice"]["assessment"] == "real"
    assert out["advice"]["confidence"] == 0.7
    assert "metadata" in out["reasoning"]
    assert out["cost_usd"] == 0.09
    assert isinstance(out["latency_ms"], int)
    assert seen["model"] == "claude-fable-5"


def test_run_fable_senior_error_result_is_status_error():
    def fake_run(**kw):
        import json as _j
        return _j.dumps({"type": "result", "is_error": True,
                         "result": "", "total_cost_usd": 0.0}) + "\n"
    out = run_fable_senior("b", model="m", mcp_config=None, allowed_tools=[],
                           in_scope=[], run_fn=fake_run)
    assert out["status"] == "error"
    assert out["advice"] == {}


def test_run_fable_senior_limit_marker_is_error():
    def fake_run(**kw):
        return "usage limit reached, resets 5pm"
    out = run_fable_senior("b", model="m", mcp_config=None, allowed_tools=[],
                           in_scope=[], run_fn=fake_run)
    assert out["status"] == "error"


def test_run_fable_senior_run_fn_raises_is_error():
    def fake_run(**kw):
        raise RuntimeError("boom")
    out = run_fable_senior("b", model="m", mcp_config=None, allowed_tools=[],
                           in_scope=[], run_fn=fake_run)
    assert out["status"] == "error"
    assert out["advice"] == {}
