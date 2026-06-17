from amaterasu.agent.orchestrator import run, _make_provider
from amaterasu.agent.provider import FakeProvider, ClaudeCodeProvider


class _Res:
    def __init__(self, out): self.stdout = out


def test_phases_subset_skips_llm_phases(tmp_path):
    # recon,rank,analyst only -> no hunt/validate/report agent calls
    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")
    provider = FakeProvider([])
    seed = [{"url": "https://api.t.com/x", "param": "f", "vuln_class": "lfi", "impact_tier": 0}]
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               seed_surface=seed, phases=["recon", "rank", "analyst"])
    assert provider.calls == []                       # no hunt/validate/report dispatched
    assert "api.t.com" in [s["host"] for s in apex.state["subdomains"]]
    assert not (tmp_path / "t.com" / "report.md").exists()   # report phase skipped


def test_phases_excluding_rank_still_no_llm(tmp_path):
    # rank is an ordering toggle — excluding it must not crash or dispatch LLM
    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")
    provider = FakeProvider([])
    seed = [{"url": "https://api.t.com/x", "param": "f", "vuln_class": "lfi", "impact_tier": 0}]
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               seed_surface=seed, phases=["recon", "analyst"])      # no rank, no hunt
    assert provider.calls == []
    assert "api.t.com" in [s["host"] for s in apex.state["subdomains"]]


def test_make_provider_claude_code(tmp_path):
    p = _make_provider("claude-code", mcp_config=tmp_path / "b.json",
                       allowed_tools=["mcp__rag__rag_search"])
    assert isinstance(p, ClaudeCodeProvider)
    assert p.allowed_tools == ["mcp__rag__rag_search"]


def test_make_provider_unknown_raises():
    import pytest
    with pytest.raises(ValueError):
        _make_provider("deepseek", mcp_config=None, allowed_tools=None)


def test_malformed_agent_replies_do_not_crash(tmp_path):
    # hunt returns a bare JSON object (not a list); validate returns a bare JSON
    # string (not an object). Both used to crash run() — now coerced safely.
    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")
    provider = FakeProvider([
        'hunt ```json\n{"vuln_class":"lfi","url":"https://api.t.com/x","poc":"p"}\n```',
        'validate ```json\n"yes it is confirmed"\n```',
        'report ```json\n{}\n```',
    ])
    seed = [{"url": "https://api.t.com/x", "param": "f", "vuln_class": "lfi", "impact_tier": 0}]
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               seed_surface=seed, phases=["recon", "rank", "hunt", "validate", "report"])
    # dict hunt reply coerced to one candidate; str validate reply -> not confirmed
    assert apex.state["confirmed"] == []
    assert (tmp_path / "t.com" / "report.md").exists()


def test_fingerprint_and_triage_populate_state(tmp_path):
    from amaterasu.agent.provider import FakeProvider
    def runner_fn(tool, target):
        import json
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx"]})),
                "nuclei": _Res(""),
                "katana": _Res("https://api.t.com/graphql\n")}.get(tool, _Res(""))
    # triage agent reply (one call per host)
    provider = FakeProvider(['t ```json\n[{"vuln_class":"graphql","signal":"/graphql","confidence":0.7,"evidence":"x"}]\n```'])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "fingerprint", "rank", "triage"])
    sd = apex.subdomain("api.t.com")
    assert "nginx" in sd.state["fingerprint"]["server"]["tech"]
    assert [s for s in apex.state["subdomains"] if s["host"] == "api.t.com"][0]["tech"] == ["nginx"]
    classes = {s["vuln_class"] for s in sd.state["suspected"]}
    assert "graphql" in classes                 # from JS endpoint + agent
    assert "request-smuggling" in classes        # deterministic from nginx
