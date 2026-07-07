from amaterasu.agent.telemetry import EventLog, parse_events


def test_agent_body_carries_session_headers():
    from amaterasu.agent.orchestrator import _session_context_block
    block = _session_context_block({"cookies": {"sid": "abc"}, "headers": {"Authorization": "Bearer X"}})
    assert "Cookie: sid=abc" in block
    assert "Authorization: Bearer X" in block
    assert _session_context_block(None) == ""


def test_hunt_body_prepends_session_block_when_session_set():
    from amaterasu.agent.orchestrator import _hunt_body
    session = {"cookies": {"sid": "abc"}, "headers": {}}
    body = _hunt_body({"vuln_class": "xss", "url": "https://x/y", "param": "q"}, [],
                       session=session)
    assert "Cookie: sid=abc" in body
    assert body.startswith("\n# AUTHENTICATED SESSION")

    body_no_session = _hunt_body({"vuln_class": "xss", "url": "https://x/y", "param": "q"}, [])
    assert "AUTHENTICATED SESSION" not in body_no_session


def test_hunt_body_with_advice_prepends_session_block_when_session_set():
    from amaterasu.agent.orchestrator import _hunt_body_with_advice
    session = {"cookies": {"sid": "abc"}, "headers": {}}
    item = {"vuln_class": "xss", "url": "https://x/y", "param": "q"}
    advice = {"assessment": "looks promising", "next_step": "try encoded payload"}
    body = _hunt_body_with_advice(item, [], advice, session=session)
    assert "Cookie: sid=abc" in body
    assert body.startswith("\n# AUTHENTICATED SESSION")

    body_no_session = _hunt_body_with_advice(item, [], advice)
    assert "AUTHENTICATED SESSION" not in body_no_session


def test_event_emit_scrubs_session_values(tmp_path):
    # A finding note containing a session value must be redacted in events.jsonl.
    ctx = {"cookies": {"sid": "SECRET123"}, "headers": {}}
    elog = EventLog(tmp_path)
    elog.set_scrub(ctx)
    elog.emit("finding", detail={"note": "hunt found sid=SECRET123 reflected"})
    text = (tmp_path / "events.jsonl").read_text()
    assert "SECRET123" not in text
    assert "<redacted>" in text

    # And the redacted event still parses cleanly.
    records = parse_events(tmp_path / "events.jsonl")
    assert len(records) == 1
    assert records[0]["detail"]["note"] == "hunt found sid=<redacted> reflected"


def test_event_emit_without_scrub_registered_is_unaffected(tmp_path):
    elog = EventLog(tmp_path)
    elog.emit("finding", detail={"note": "plain note"})
    text = (tmp_path / "events.jsonl").read_text()
    assert "plain note" in text
