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


def test_specialized_dispatch_uses_suspected_topn_and_seed(tmp_path):
    from amaterasu.agent.provider import FakeProvider
    def runner_fn(tool, target):
        import json
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx"]})),
                "nuclei": _Res(""), "katana": _Res("")}.get(tool, _Res(""))
    # calls in order: triage(host) -> hunt(class1) -> validate -> hunt(class2) -> validate -> report
    provider = FakeProvider([
        't ```json\n[{"vuln_class":"ssrf","signal":"url param","confidence":0.9,"evidence":"e1"},{"vuln_class":"idor","signal":"/api/u/1","confidence":0.6,"evidence":"e2"}]\n```',
        'h ```json\n[{"vuln_class":"ssrf","url":"https://api.t.com/","poc":"p"}]\n```',
        'v ```json\n{"confirmed": false, "severity": "low", "poc": "p"}\n```',
        'h ```json\n[]\n```',
        'v-unused',
        'r ```json\n{}\n```',
    ])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "fingerprint", "rank", "triage", "hunt", "validate", "report"],
               max_hunts=5)
    # the ssrf hunt prompt carried the persona, the ssrf skill, and the triage seed
    hunt_prompt = next(c for c in provider.calls if "# ROLE: hunt" in c)
    assert "# SKILL: ssrf-hunting" in hunt_prompt
    assert "url param" in hunt_prompt                 # triage signal seeded into body
    assert (tmp_path / "t.com" / "report.md").exists()


def test_full_pipeline_no_crash_with_fakes(tmp_path):
    from amaterasu.agent.provider import FakeProvider
    def runner_fn(tool, target):
        import json
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx", "react"]})),
                "nuclei": _Res("[CVE-2023-1234] [http] [high] https://api.t.com"),
                "katana": _Res("https://api.t.com/graphql\n")}.get(tool, _Res(""))
    provider = FakeProvider([])   # exhausted -> safe empty-json default for every call
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               max_hunts=4)        # default PHASES = full pipeline
    sd = apex.subdomain("api.t.com")
    assert sd.state["fingerprint"]["server"]["tech"]        # fingerprint ran
    assert sd.state["suspected"]                            # triage ran (deterministic at least)
    assert (tmp_path / "t.com" / "report.md").exists()      # report written
    assert apex.state["confirmed"] == []                    # empty replies -> nothing confirmed


def test_per_phase_models_selected(tmp_path):
    from amaterasu.agent.provider import FakeProvider
    from amaterasu.agent.config import MODEL_MID, MODEL_CHEAP
    def runner_fn(tool, target):
        import json
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx"]})),
                "nuclei": _Res(""), "katana": _Res("")}.get(tool, _Res(""))
    # triage -> suspected ssrf@0.9 (high -> MID hunt); hunt -> 1 cand; validate; report
    provider = FakeProvider([
        't ```json\n[{"vuln_class":"ssrf","signal":"url param","confidence":0.9,"evidence":"e"}]\n```',
        'h ```json\n[{"vuln_class":"ssrf","url":"https://api.t.com/","poc":"p"}]\n```',
        'v ```json\n{"confirmed": false, "severity": "low", "poc": "p"}\n```',
        'r ```json\n{}\n```',
    ])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               max_hunts=5)        # model=None -> policy
    # call order: triage, hunt, validate, report
    assert provider.models[0] == MODEL_MID        # triage
    assert provider.models[1] == MODEL_MID        # hunt: suspected conf 0.9 >= 0.6
    assert provider.models[2] == MODEL_MID        # validate
    assert provider.models[3] == MODEL_CHEAP      # report


def test_model_override_forces_uniform(tmp_path):
    from amaterasu.agent.provider import FakeProvider
    def runner_fn(tool, target):
        import json
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx"]})),
                "nuclei": _Res(""), "katana": _Res("")}.get(tool, _Res(""))
    provider = FakeProvider([])   # exhausted -> empty json everywhere
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               model="claude-opus-4-8", max_hunts=3)
    assert provider.models and all(m == "claude-opus-4-8" for m in provider.models)


def test_hunt_body_mentions_consult_option():
    from amaterasu.agent.orchestrator import _hunt_body
    body = _hunt_body({"vuln_class": "ssrf", "url": "https://h/", "param": ""}, [])
    assert "consult" in body.lower()
