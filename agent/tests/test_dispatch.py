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


def test_build_roe_caps_response_dumps():
    # Context-discipline: the agent must be told not to paste full HTTP response
    # bodies back into its transcript (the airbnb hunt ballooned to 6.45M tokens
    # by re-feeding full curl HTML dumps across 40 turns).
    roe = build_roe(["api.t.com"])
    low = roe.lower()
    assert "full" in low and ("body" in low or "response" in low)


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


class _RecordThinking:
    def __init__(self): self.thinking = "unset"
    def complete(self, prompt, *, model, max_turns, timeout, tools_on=False, thinking=None):
        self.thinking = thinking
        return "```json\n{}\n```"


def test_run_agent_passes_thinking_to_provider():
    prov = _RecordThinking()
    run_agent("hunt", "body", ["api.t.com"], provider=prov,
              model="deepseek-v4-pro", thinking=(True, "high"))
    assert prov.thinking == (True, "high")


def test_run_agent_injects_persona_and_skill_into_prompt():
    # Capability-parity guard: the skill/persona context must reach the provider
    # prompt regardless of provider (DeepSeek gets the same context claude did).
    seen = {}

    class _Cap:
        def complete(self, prompt, *, model, max_turns, timeout, tools_on=False, thinking=None):
            seen["prompt"] = prompt
            return "```json\n{}\n```"

    run_agent("hunt", "TASK-BODY", ["api.t.com"], provider=_Cap(),
              model="deepseek-v4-pro", vuln_class="ssrf")
    assert "RULES OF ENGAGEMENT" in seen["prompt"]   # ROE present
    assert "TASK-BODY" in seen["prompt"]              # task body present
    # build_context output (persona/skill) precedes the task body (cache-friendly order)
    assert seen["prompt"].index("RULES OF ENGAGEMENT") < seen["prompt"].index("TASK-BODY")


def test_fake_provider_accepts_thinking_kwarg():
    p = FakeProvider(["ok"])
    assert p.complete("x", model="m", max_turns=1, timeout=1, thinking=(True, "max")) == "ok"


def test_run_agent_tools_on_defaults_false():
    prov = FakeProvider(["[]"])
    run_agent("triage", "body", ["*.t.com"], provider=prov)
    assert prov.last_kwargs.get("tools_on") is False


def test_run_agent_tools_on_forwarded_true():
    prov = FakeProvider(["[]"])
    run_agent("cve-analyst", "body", ["*.t.com"], provider=prov, tools_on=True)
    assert prov.last_kwargs.get("tools_on") is True
