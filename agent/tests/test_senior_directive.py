from amaterasu.agent import orchestrator as orch
from amaterasu.agent.consult import ConsultLedger


def test_hunt_body_surfaces_next_probe_as_mandatory():
    item = {"url": "https://t.example.com/r", "vuln_class": "ssrf", "param": "u"}
    advice = {"next_probe": {"request": "GET /r?u=http://169.254.169.254/ HTTP/1.1",
                             "expect": "metadata body"}, "advice": "chain to SSRF"}
    body = orch._hunt_body_with_advice(item, [], advice)
    assert "169.254.169.254" in body
    assert "do not consult again" in body.lower()


def test_second_consult_on_same_lead_denied():
    # CONSULT_PER_LEAD = 1: after one recorded consult, the same lead is inadmissible.
    led = ConsultLedger(live_hosts=5)
    req = {"reason": "blocked", "signal": "x", "tried": ["a"]}
    key = "lead-1"
    assert led.admit(key, req) is True
    led.record(key)
    assert led.admit(key, req) is False
