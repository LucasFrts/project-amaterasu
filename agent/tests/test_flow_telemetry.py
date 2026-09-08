import json

from amaterasu.agent import cost_report
from amaterasu.agent import flow as flow_mod
from amaterasu.agent.tests.test_flow_cli import _Backend, _Chrome, _rows  # noqa: F401


def _events(apex_dir):
    p = apex_dir / "events.jsonl"
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]


def test_record_emits_start_and_stop(tmp_path):
    flow_mod.record("shop.test", apex_dir=tmp_path, task="t", name="f",
                    flow_type="checkout", in_patterns=["shop.test"], out_patterns=[],
                    chrome_fn=_Chrome(), backend_fn=lambda port: _Backend(_rows(2)),
                    driver_fn=lambda task, cdp_port: {"status": "completed",
                                                      "steps": 2, "cost_usd": 0.03,
                                                      "why": ""})
    types = [e["type"] for e in _events(tmp_path)]
    assert "flow_record_start" in types and "flow_record_stop" in types
    stop = [e for e in _events(tmp_path) if e["type"] == "flow_record_stop"][0]
    assert stop["detail"]["steps_recorded"] == 2
    assert stop["detail"]["status"] == "completed"


def test_a_stall_is_reported_as_its_own_event(tmp_path):
    """The stall rate is the measurement that makes the DOM-only DeepSeek choice
    revisable with evidence rather than argument."""
    flow_mod.record("shop.test", apex_dir=tmp_path, task="t", name="f",
                    flow_type="checkout", in_patterns=["shop.test"], out_patterns=[],
                    chrome_fn=_Chrome(), backend_fn=lambda port: _Backend(_rows(1)),
                    driver_fn=lambda task, cdp_port: {"status": "stalled", "steps": 1,
                                                      "cost_usd": 0.01,
                                                      "why": "captcha wall"})
    stalls = [e for e in _events(tmp_path) if e["type"] == "flow_driver_stall"]
    assert stalls and "captcha" in stalls[0]["detail"]["why"]


def test_cost_report_summarizes_flows():
    events = [
        {"type": "flow_record_stop", "detail": {"name": "a", "status": "completed",
                                                "cost_usd": 0.03, "steps_recorded": 9}},
        {"type": "flow_record_stop", "detail": {"name": "b", "status": "stalled",
                                                "cost_usd": 0.01, "steps_recorded": 2}},
    ]
    out = cost_report.analyze_run(events)
    assert out["flows"]["recorded"] == 2
    assert abs(out["flows"]["cost_usd"] - 0.04) < 1e-9
    assert out["flows"]["stalled"] == 1


def test_cost_report_flows_key_present_with_no_flow_events():
    out = cost_report.analyze_run([{"type": "llm_call", "detail": {"cost_usd": 1.0}}])
    assert out["flows"] == {"recorded": 0, "cost_usd": 0.0, "stalled": 0}
