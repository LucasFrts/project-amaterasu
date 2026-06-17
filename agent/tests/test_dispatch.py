from amaterasu.agent.dispatch import build_roe, extract_json, run_agent
from amaterasu.agent.provider import FakeProvider


def test_extract_json_prefers_last_fenced():
    assert extract_json('```json\n[{"a":1}]\n``` end') == [{"a": 1}]
    assert extract_json('text {"x": "y"} more') == {"x": "y"}
    assert extract_json("no json here") is None
    assert extract_json('first {"a":1} then ```json\n{"b":2}\n```') == {"b": 2}


def test_build_roe_lists_scope():
    roe = build_roe(["*.t.com", "api.t.com"])
    assert "*.t.com" in roe and "api.t.com" in roe
    assert "json" in roe.lower()                  # tells the agent to emit json


def test_run_agent_prepends_roe_and_parses(monkeypatch):
    p = FakeProvider(['done ```json\n[{"vuln_class":"lfi","poc":"x"}]\n```'])
    out = run_agent("hunt", "body of the task", ["*.t.com"], provider=p)
    assert out["data"] == [{"vuln_class": "lfi", "poc": "x"}]
    # ROE + body were sent to the provider
    assert "RULES OF ENGAGEMENT" in p.calls[0]
    assert "body of the task" in p.calls[0]


def test_run_agent_handles_no_json():
    p = FakeProvider(["the agent rambled with no json block"])
    out = run_agent("hunt", "task", ["*.t.com"], provider=p)
    assert out["data"] is None                    # soft failure, no crash
