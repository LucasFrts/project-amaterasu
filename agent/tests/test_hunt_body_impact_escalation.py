"""Change 2: the terminal stop-condition defines 'one confirmed PoC' as a single
DEMONSTRATES-IMPACT observation, not bare reflection; anti-wander, no-over-extract and
the status:continue protocol survive."""
from amaterasu.agent.orchestrator import _hunt_body


def _body(vuln_class):
    return _hunt_body({"url": "https://h/", "host": "h", "param": "q",
                       "vuln_class": vuln_class, "seed": None, "case": "suspected"})


def test_xss_stop_condition_demands_execution_not_reflection():
    body = _body("xss")
    assert "demonstrate" in body.lower()
    assert "execution" in body
    assert "XSS reflects your payload unescaped" not in body


def test_anti_wander_guard_preserved():
    assert "this lead only" in _body("xss")


def test_continue_protocol_preserved():
    assert 'status":"continue"' in _body("xss")


def test_read_class_asks_for_one_decisive_step_no_over_extract():
    body = _body("idor")
    assert "one decisive" in body.lower()
    assert "over-extract" in body.lower()
