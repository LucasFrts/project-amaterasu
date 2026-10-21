import pytest

from amaterasu.agent.orchestrator import run, _make_provider
from amaterasu.agent.provider import FakeProvider, ClaudeCodeProvider


@pytest.fixture(autouse=True)
def _no_cve_corpus(monkeypatch):
	"""Hermetic: the cve_analyst phase must not depend on the real CVE index,
	and must not fire unexpectedly for tests that don't care about it.
	Force match_cves -> [] so context_cves is empty regardless of whether the
	local watchstack-cve index exists, AND force fp_products -> [] so the
	staleness-fallback gate (orchestrator.py) doesn't fire for every test that
	happens to mock a tech-fingerprinted host (e.g. tech: ["nginx"], used
	throughout this file as a generic placeholder) -- that extra provider
	call would otherwise shift call-order/index assertions in unrelated
	tests. Tests that specifically exercise the fallback gate re-patch
	fp_products back to the real _fp_products themselves."""
	monkeypatch.setattr("amaterasu.agent.cve_match.match_cves",
	                    lambda *a, **k: [])
	monkeypatch.setattr("amaterasu.agent.cve_match.fp_products",
	                    lambda *a, **k: [])


class _Res:
    def __init__(self, out): self.stdout = out


@pytest.fixture(autouse=True)
def _reachable_by_default(monkeypatch):
    """S0 (Task 3): the hunt loop fires a real GET (host_budget.probe_reachable)
    before a host's first lead, via replay_mod.build_send_fn() unless the run()
    call injects reachability_send_fn itself. None of the fake hosts in this file
    exist on the real network, so default the probe to reachable everywhere;
    a test that wants to exercise unreachable behavior passes its own
    reachability_send_fn explicitly and this fixture no longer matters to it."""
    from amaterasu.agent import replay as replay_mod
    monkeypatch.setattr(
        replay_mod, "build_send_fn",
        lambda *a, **k: (lambda m, u, h, b: {"status": 200, "headers": {}, "body": ""}))


def test_phases_subset_skips_llm_phases(tmp_path):
    # recon only -> no hunt/validate/report agent calls
    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")
    provider = FakeProvider([])
    seed = [{"url": "https://api.t.com/x", "param": "f", "vuln_class": "lfi", "impact_tier": 0}]
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               seed_surface=seed, phases=["recon"])
    assert provider.calls == []                       # no hunt/validate/report dispatched
    assert "api.t.com" in [s["host"] for s in apex.state["subdomains"]]
    assert not (tmp_path / "t.com" / "report.md").exists()   # report phase skipped


def test_make_provider_claude_code(tmp_path):
    p = _make_provider("claude-code", in_scope=["api.t.com"],
                       mcp_config=tmp_path / "b.json",
                       allowed_tools=["mcp__rag__rag_search"])
    assert isinstance(p, ClaudeCodeProvider)
    assert p.allowed_tools == ["mcp__rag__rag_search"]


def test_make_provider_unknown_raises():
    import pytest
    with pytest.raises(ValueError):
        _make_provider("nope", in_scope=[], mcp_config=None, allowed_tools=None)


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
               seed_surface=seed, phases=["recon", "hunt", "validate", "report"])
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
    # batched triage agent reply — one call covers the whole (1-host) chunk
    provider = FakeProvider(['t ```json\n'
        '[{"host": "api.t.com", "suspected": '
        '[{"vuln_class":"graphql","signal":"/graphql","confidence":0.7,"evidence":"x"}]}]\n```'])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "fingerprint", "triage"])
    sd = apex.subdomain("api.t.com")
    assert "nginx" in sd.state["fingerprint"]["server"]["tech"]
    assert [s for s in apex.state["subdomains"] if s["host"] == "api.t.com"][0]["tech"] == ["nginx"]
    classes = {s["vuln_class"] for s in sd.state["suspected"]}
    assert "graphql" in classes                 # from JS endpoint + agent
    assert "request-smuggling" in classes        # deterministic from nginx


def test_specialized_dispatch_uses_suspected_topn_and_seed(monkeypatch, tmp_path):
    from amaterasu.agent.provider import FakeProvider
    def runner_fn(tool, target):
        import json
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx"]})),
                "nuclei": _Res(""), "katana": _Res("")}.get(tool, _Res(""))
    # Pinned to width=1: this test seeds TWO suspected classes (ssrf + idor), both
    # dispatched in the SAME wave. At the real default HUNT_WAVE_WIDTH=4 they (and
    # any always-on baseline leads sharing the wave) race to append to the shared
    # FakeProvider.calls list concurrently, making `next(c for c in provider.calls
    # if "# ROLE: hunt" in c)` pick whichever hunt call happened to land first —
    # nondeterministic. Confirmed via 5x-repeat reproduction, including on
    # a35aef4 (before payload_forge existed): this is a pre-existing race, not a
    # payload_forge-caused one, that simply never got the width=1 pin its sibling
    # tests in this file already carry (see test_compaction_chains_hunt_laps_then_
    # confirms / test_per_phase_models_selected / test_hunt_consult_dispatches_
    # senior_and_rehunts above and below for the identical rationale).
    from amaterasu.agent import orchestrator as _orch
    monkeypatch.setattr(_orch, "HUNT_WAVE_WIDTH", 1)
    # calls in order: triage(batch) -> hunt(class1) -> validate -> hunt(class2) -> validate -> report
    provider = FakeProvider([
        't ```json\n[{"host": "api.t.com", "suspected": '
        '[{"vuln_class":"ssrf","signal":"url param","confidence":0.9,"evidence":"e1"},'
        '{"vuln_class":"idor","signal":"/api/u/1","confidence":0.6,"evidence":"e2"}]}]\n```',
        'h ```json\n[{"vuln_class":"ssrf","url":"https://api.t.com/","poc":"p"}]\n```',
        'v ```json\n{"confirmed": false, "severity": "low", "poc": "p"}\n```',
        'h ```json\n[]\n```',
        'v-unused',
        'r ```json\n{}\n```',
    ])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "fingerprint", "triage", "hunt", "validate", "report"],
               max_hunts=5)
    hunt_prompt = next(c for c in provider.calls if "# ROLE: hunt" in c)
    assert "# SKILL: ssrf-hunting" in hunt_prompt
    assert "url param" in hunt_prompt                 # triage signal seeded into body
    assert (tmp_path / "t.com" / "report.md").exists()


class _RecProvider(FakeProvider):
    """FakeProvider that records (role-tag, max_turns) for every dispatch."""
    def __init__(self, responses=None):
        super().__init__(responses)
        self.turns_by_role = []

    def complete(self, prompt, *, model="", max_turns=0, timeout=0,
                 tools_on=False, thinking=None):
        role = "hunt" if "# ROLE: hunt" in prompt else (
            "triage" if "triage" in prompt.lower()[:200] else "other")
        self.turns_by_role.append((role, max_turns))
        return super().complete(prompt, model=model, max_turns=max_turns,
                                timeout=timeout, tools_on=tools_on, thinking=thinking)


def test_hunt_dispatch_threads_per_case_turn_budget(tmp_path):
    from amaterasu.agent.config import (HUNT_SUSPECTED_HI_MAX_TURNS,
                                        HUNT_SUSPECTED_MAX_TURNS)
    def runner_fn(tool, target):
        import json
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx"]})),
                "nuclei": _Res(""), "katana": _Res("")}.get(tool, _Res(""))
    # triage seeds two suspected classes: hi-confidence ssrf, lo-confidence idor.
    provider = _RecProvider([
        't ```json\n[{"host": "api.t.com", "suspected": '
        '[{"vuln_class":"ssrf","signal":"u","confidence":0.9,"evidence":"e"},'
        '{"vuln_class":"idor","signal":"u","confidence":0.3,"evidence":"e"}]}]\n```',
        'h ```json\n[]\n```',          # ssrf hunt -> no candidate
        'h ```json\n[]\n```',          # idor hunt -> no candidate
        'r ```json\n{}\n```',
    ])
    # Exercises the compaction-OFF (single-session) path: the per-case turn
    # budget is threaded straight to the provider call. Pinned to
    # compaction=False because HUNT_COMPACTION now defaults True — under
    # compaction the budget is spent as HUNT_LAP_MAX_TURNS laps instead, which
    # is covered by test_compaction_chains_hunt_laps_then_confirms and
    # test_config.py::test_hunt_max_turns_scales_with_lead_strength.
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
        phases=["recon", "fingerprint", "triage", "hunt", "report"],
        max_hunts=5, compaction=False)
    hunt_turns = [t for role, t in provider.turns_by_role if role == "hunt"]
    # hi-confidence suspected lead gets more turns than the lo-confidence one,
    # and neither gets the full 40-turn budget reserved for real seeds.
    assert HUNT_SUSPECTED_HI_MAX_TURNS in hunt_turns
    assert HUNT_SUSPECTED_MAX_TURNS in hunt_turns
    assert all(t < 40 for t in hunt_turns)


def test_suspected_union_survives_when_surface_exists(tmp_path):
    # A host with BOTH seeded surface (xss, from seed_surface) AND a triage-suspected
    # class (broken-auth) must hunt BOTH -- the old `if seeded: ... elif suspected:`
    # threw the suspected class away whenever any seeded surface existed. This is the
    # union fix: seeded surface + top suspected host-leads, deduped by Worklist key.
    def runner_fn(tool, target):
        import json
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx"]})),
                "nuclei": _Res(""), "katana": _Res("")}.get(tool, _Res(""))
    provider = FakeProvider([
        't ```json\n[{"host": "api.t.com", "suspected": '
        '[{"vuln_class":"broken-auth","signal":"u","confidence":0.8,"evidence":"e"}]}]\n```',
        'h ```json\n[]\n```',   # seeded xss hunt -> no candidate
        'h ```json\n[]\n```',   # suspected broken-auth hunt -> no candidate
        'r ```json\n{}\n```',
    ])
    seed = [{"url": "https://api.t.com/x", "host": "api.t.com", "param": "f",
             "vuln_class": "xss", "impact_tier": 0}]
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
        seed_surface=seed,
        phases=["recon", "fingerprint", "triage", "hunt", "validate", "report"],
        max_hunts=5)
    hunt_prompts = [c for c in provider.calls if "# ROLE: hunt" in c]
    skills_seen = set()
    for c in hunt_prompts:
        if "# SKILL: xss-hunting" in c:
            skills_seen.add("xss")
        if "# SKILL: auth-bypass" in c:
            skills_seen.add("broken-auth")
    assert "xss" in skills_seen           # seeded surface lead still hunted
    assert "broken-auth" in skills_seen   # suspected class NOT dropped by the union


def test_compaction_chains_hunt_laps_then_confirms(monkeypatch, tmp_path):
    # With compaction on, a hunt that returns continue->candidate runs as two hunt
    # dispatches (laps), threading the carry-forward, and still confirms.
    import json
    def runner_fn(tool, target):
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx"]})),
                "nuclei": _Res(""), "katana": _Res(""), "linkfinder": _Res("")}.get(tool, _Res(""))
    provider = FakeProvider([
        't ```json\n[{"host": "api.t.com", "suspected": '
        '[{"vuln_class":"ssrf","signal":"u","confidence":0.9,"evidence":"e"}]}]\n```',
        # payload_smith (ssrf is a PAYLOAD_CLASSES member -> forge dispatches once
        # before the first hunt lap; empty scenarios keeps the lap-chain untouched).
        'pf ```json\n[]\n```',
        # FIX 6 early cut ends a first-checkpoint 'continue' with no reachable surface. This
        # lap really reached /api: the production-shaped reply is {status, carry_forward}
        # only, so the outcome evidence lives in the prose wrapping the JSON (`raw`), which
        # reply_surface_reached scans.
        'lap1 sent GET /api — it returned HTTP/1.1 200 OK with a JSON user list; '
        'trying ssrf param next. ```json\n'
        '{"status":"continue","carry_forward":"reached /api, ssrf next"}\n```',
        'lap2 ```json\n[{"vuln_class":"ssrf","url":"https://api.t.com/","poc":"p","request":"GET / HTTP/1.1\\nHost: api.t.com\\n\\n","response":"HTTP/1.1 200 OK"}]\n```',
        'v ```json\n{"confirmed": true, "severity": "high", "poc": "GET https://api.t.com/?u=x"}\n```',
        'r ```json\n{}\n```',
    ])
    # Pinned to width=1: a shared-queue FakeProvider scripted for a strict
    # lock-step lap chain races against always-on baseline leads sharing the wave
    # at width>1 (see test_run_mock_end_to_end in test_orchestrator.py).
    from amaterasu.agent import orchestrator as _orch
    monkeypatch.setattr(_orch, "HUNT_WAVE_WIDTH", 1)
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "fingerprint", "triage", "hunt", "validate", "report"],
               max_hunts=5, compaction=True)
    hunt_calls = [c for c in provider.calls if "# ROLE: hunt" in c]
    # a second lap was dispatched, seeded with lap-1's carry-forward summary
    seeded = [c for c in hunt_calls if "reached /api, ssrf next" in c]
    assert seeded and "carry-forward" in seeded[0].lower()
    assert len(apex.state["confirmed"]) == 1            # candidate still confirmed


def test_fingerprint_runs_content_discovery_on_core_host(tmp_path):
    # A core-tier reachable host gets ffuf/gau content discovery merged into its
    # endpoint map during fingerprint (the deterministic surface-build the airbnb
    # run lacked).
    import json
    def runner_fn(tool, target):
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx"]})),
                "nuclei": _Res(""), "katana": _Res(""), "linkfinder": _Res(""),
                "ffuf": _Res("api/v3/explore_tabs\n"),
                "gau": _Res("https://api.t.com/legacy\n")}.get(tool, _Res(""))
    provider = FakeProvider([])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "fingerprint"])
    eps = apex.subdomain("api.t.com").state["fingerprint"]["js"]["endpoints"]
    assert "https://api.t.com/api/v3/explore_tabs" in eps   # ffuf-discovered
    assert "https://api.t.com/legacy" in eps                # gau-discovered


def test_report_skips_llm_when_no_confirmed_findings(tmp_path):
    # With zero confirmed findings the report phase must NOT spend an LLM call
    # (the airbnb run wasted one producing an "I see no findings" notice). It
    # writes the deterministic fallback instead.
    import json
    def runner_fn(tool, target):
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx"]})),
                "nuclei": _Res(""), "katana": _Res("")}.get(tool, _Res(""))
    provider = FakeProvider([])     # every dispatch -> empty -> nothing confirmed
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               max_hunts=3)
    assert apex.state["confirmed"] == []
    assert not any("# ROLE: report" in c for c in provider.calls)   # no report LLM call
    report = (tmp_path / "t.com" / "report.md").read_text()
    assert "No confirmed findings" in report                        # deterministic fallback


def test_triage_no_signal_host_uses_cheap_tier(tmp_path):
    # A reachable host with no real deterministic signal must triage on the cheap
    # tier even though it is "in the top N" (the airbnb regression: 9/9 hosts on pro).
    from amaterasu.agent.config import MODEL_CHEAP
    import json
    def runner_fn(tool, target):
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": []})),
                "nuclei": _Res(""), "katana": _Res("")}.get(tool, _Res(""))
    provider = FakeProvider(['t ```json\n[{"host": "api.t.com", "suspected": []}]\n```'])
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
        phases=["recon", "fingerprint", "triage"])
    assert provider.models == [MODEL_CHEAP]     # the one batched triage call ran cheap


def test_triage_batches_hosts_and_emits_per_host_batch_event(tmp_path):
    """3 hosts, TRIAGE_BATCH_SIZE-independent assertion: one triage_batch event
    per host, all sharing the same parent (the one llm_call id), all sharing
    the same batch_hosts list."""
    from amaterasu.agent.provider import FakeProvider
    from amaterasu.agent.telemetry import parse_events
    def runner_fn(tool, target):
        import json
        hosts_by_target = {"t.com": "a.t.com\nb.t.com\nc.t.com\n"}
        return {"subfinder": _Res(hosts_by_target.get(target, "")),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx"]})),
                "nuclei": _Res(""), "katana": _Res("")}.get(tool, _Res(""))
    provider = FakeProvider(['t ```json\n'
        '[{"host": "a.t.com", "suspected": []},'
        '{"host": "b.t.com", "suspected": []},'
        '{"host": "c.t.com", "suspected": []}]\n```'])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "fingerprint", "triage"])
    events = parse_events(apex.dir / "events.jsonl")
    batch_events = [e for e in events if e["type"] == "triage_batch"]
    assert {e["host"] for e in batch_events} == {"a.t.com", "b.t.com", "c.t.com"}
    parents = {e["parent"] for e in batch_events}
    assert len(parents) == 1 and next(iter(parents)) is not None
    llm_call_ids = {e["id"] for e in events if e["type"] == "llm_call" and e["phase"] == "triage"}
    assert parents == llm_call_ids
    for e in batch_events:
        assert set(e["detail"]["batch_hosts"]) == {"a.t.com", "b.t.com", "c.t.com"}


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


def test_triage_skips_hosts_with_no_fingerprint(tmp_path):
    import json
    def runner_fn(tool, target):
        if tool == "subfinder" and target == "t.com":
            return _Res("api.t.com\n")
        if tool == "subfinder" and target == "zone.net":
            return _Res("box.zone.net\n")
        if tool == "httpx-fp":
            return _Res(json.dumps({"status_code": 200, "tech": ["nginx"]}))
        return _Res("")
    # FakeProvider.complete() returns a safe '{}' default once its canned-response
    # queue is exhausted (see agent/provider.py) rather than raising, so an empty
    # `suspected` list for box.zone.net would hold true either way — the real
    # discriminator is the call count: only api.t.com (core, fingerprinted) must
    # reach run_triage at all.
    provider = FakeProvider(
        ['t ```json\n[{"host": "api.t.com", "suspected": '
         '[{"vuln_class":"ssrf","signal":"s","confidence":0.9,"evidence":"e"}]}]\n```'])
    apex = run("t.com", in_scope=["*.t.com", "*.zone.net"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "fingerprint", "triage"])
    assert apex.subdomain("api.t.com").state["suspected"]
    triage_calls = [c for c in provider.calls if "# ROLE: triage" in c]
    assert len(triage_calls) == 1     # box.zone.net (internal, no fingerprint) skipped


def test_default_tier_cascade_excludes_internal_from_hunt(tmp_path):
    import json
    def runner_fn(tool, target):
        if tool == "subfinder" and target == "t.com":
            return _Res("api.t.com\n")
        if tool == "subfinder" and target == "zone.net":
            return _Res("box.zone.net\n")
        if tool == "httpx-fp":
            return _Res(json.dumps({"status_code": 200, "tech": ["nginx"]}))
        return _Res("")
    # default tier="core" and phases=None (full default pipeline). Only api.t.com
    # (core) should ever reach triage/hunt/validate; box.zone.net (internal) has no
    # fingerprint and must be skipped entirely — proving the cascade actually holds
    # for the hunt loop, not just for triage.
    provider = FakeProvider([
        't ```json\n[{"host": "api.t.com", "suspected": '
        '[{"vuln_class":"ssrf","signal":"url param","confidence":0.9,"evidence":"e"}]}]\n```',
        'h ```json\n[{"vuln_class":"ssrf","url":"https://api.t.com/","poc":"p"}]\n```',
        'v ```json\n{"confirmed": false, "severity": "low", "poc": "p"}\n```',
        'r ```json\n{}\n```',
    ])
    apex = run("t.com", in_scope=["*.t.com", "*.zone.net"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               max_hunts=5)        # phases=None -> full default pipeline, tier="core" default
    # internal host never appears in any provider call (triage/hunt/validate/report)
    assert not any("box.zone.net" in c for c in provider.calls)
    # core host DOES get hunted — proves the assertion above isn't vacuous
    hunt_calls = [c for c in provider.calls if "# ROLE: hunt" in c]
    assert hunt_calls and any("api.t.com" in c for c in hunt_calls)


def test_per_phase_models_selected(monkeypatch, tmp_path):
    from amaterasu.agent.provider import FakeProvider
    from amaterasu.agent.config import MODEL_MID, MODEL_CHEAP
    def runner_fn(tool, target):
        import json
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx"]})),
                "nuclei": _Res(""), "katana": _Res("")}.get(tool, _Res(""))
    # triage -> suspected ssrf@0.9 (high -> MID hunt); hunt -> 1 cand; validate
    # CONFIRMS (in-scope poc) so the report phase has a finding to write up.
    # cve_analyst does NOT fire here: the file's autouse _no_cve_corpus
    # fixture forces both match_cves() and fp_products() to [] for hermeticity
    # (see that fixture's docstring) so this test's call-order stays 4 calls.
    provider = FakeProvider([
        't ```json\n[{"host": "api.t.com", "suspected": '
        '[{"vuln_class":"ssrf","signal":"url param","confidence":0.9,"evidence":"e"}]}]\n```',
        # payload_smith (ssrf is a PAYLOAD_CLASSES member -> forge dispatches once
        # before the hunt call below; empty scenarios keeps the hunt body untouched).
        'pf ```json\n[]\n```',
        'h ```json\n[{"vuln_class":"ssrf","url":"https://api.t.com/","poc":"p","request":"GET / HTTP/1.1\\nHost: api.t.com\\n\\n","response":"HTTP/1.1 200 OK"}]\n```',
        'v ```json\n{"confirmed": true, "severity": "high", "poc": "GET https://api.t.com/?u=x"}\n```',
        'r ```json\n{}\n```',
    ])
    # Pinned to width=1: asserts an exact index into provider.models by CALL
    # ORDER — meaningful only under single-threaded dispatch. At width>1, the
    # always-on baseline leads sharing the wave race the same call-order list
    # (see test_run_mock_end_to_end in test_orchestrator.py).
    from amaterasu.agent import orchestrator as _orch
    monkeypatch.setattr(_orch, "HUNT_WAVE_WIDTH", 1)
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               max_hunts=5,        # model=None -> policy
               # explore_bot is LLM-driven (unlike battery) and would consume
               # this test's tightly-sized FakeProvider queue out of order —
               # excluded here since this test is about per-phase model
               # selection for triage/hunt/validate/report, not explore_bot.
               phases=["recon", "fingerprint", "triage", "battery", "cve_analyst",
                       "hunt", "auth_hunt", "strix_exploit", "validate", "report"])
    # call order: triage, payload_smith (forge), hunt, validate, report
    assert provider.models[0] == MODEL_CHEAP      # triage: bare nginx = weak signal (0.4 < cut)
    assert provider.models[1] == MODEL_MID        # payload_smith forge dispatch
    assert provider.models[2] == MODEL_MID        # hunt: suspected conf 0.9 >= 0.6
    assert provider.models[3] == MODEL_MID        # validate
    assert apex.state["confirmed"]                # finding confirmed -> report runs
    assert provider.models[-1] == MODEL_CHEAP     # report (last phase, only when findings)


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
               model="claude-opus-4-8", max_hunts=3,
               # explore_bot intentionally pins its own calls to MODEL_CHEAP
               # (agent/explore_bot.py, Task 6) regardless of a --model
               # override — excluded here since this test is about the
               # uniform-override policy for the rest of the pipeline.
               phases=["recon", "fingerprint", "triage", "battery", "cve_analyst",
                       "hunt", "auth_hunt", "strix_exploit", "validate", "report"])
    assert provider.models and all(m == "claude-opus-4-8" for m in provider.models)


def test_hunt_body_mentions_consult_option():
    from amaterasu.agent.orchestrator import _hunt_body
    body = _hunt_body({"vuln_class": "ssrf", "url": "https://h/", "param": ""})
    assert "consult" in body.lower()


def test_hunt_consult_dispatches_senior_and_rehunts(monkeypatch, tmp_path):
    from amaterasu.agent.provider import FakeProvider
    from amaterasu.agent.config import MODEL_HEAVY
    # Pinned to width=1: a shared-queue FakeProvider scripted for a strict
    # lock-step (hunt -> consult -> senior -> rehunt) races against always-on
    # baseline leads sharing the wave at width>1 (see test_run_mock_end_to_end
    # in test_orchestrator.py).
    from amaterasu.agent import orchestrator as _orch
    monkeypatch.setattr(_orch, "HUNT_WAVE_WIDTH", 1)
    def runner_fn(tool, target):
        import json
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx"]})),
                "nuclei": _Res(""), "katana": _Res("")}.get(tool, _Res(""))
    # triage -> ssrf@0.9 ; hunt -> CONSULT ; senior -> advice ; continued hunt -> cand ;
    # validate -> confirm ; report
    provider = FakeProvider([
        't ```json\n[{"host": "api.t.com", "suspected": '
        '[{"vuln_class":"ssrf","signal":"url param","confidence":0.9,"evidence":"e"}]}]\n```',
        # payload_smith (ssrf is a PAYLOAD_CLASSES member -> forge dispatches once
        # before the first hunt call below; empty scenarios keeps this lock-step
        # untouched. The senior-advised rehunt below bypasses the forge entirely
        # (it calls run_agent("hunt", ...) directly from _run_consult), so no
        # second forge dispatch is consumed here.
        'pf ```json\n[]\n```',
        'h ```json\n{"reason":"strong_candidate","host":"api.t.com","vuln_class":"ssrf",'
        '"goal":"prove ssrf","tried":["GET /fetch?url=http://127.0.0.1 -> 200"],'
        '"signal":"timing diff on internal host","blockers":"WAF on raw IP",'
        '"question":"how do I reach metadata?"}\n```',
        's ```json\n{"assessment":"likely ssrf","next_steps":[{"action":"GET /fetch?url=http://169.254.169.254/","why":"metadata","expect":"creds body"}],"tool":"burp","stop_if":"403","confidence":0.7}\n```',
        'h2 ```json\n[{"vuln_class":"ssrf","url":"https://api.t.com/fetch","poc":"GET ...169.254...","request":"GET /fetch HTTP/1.1\\nHost: api.t.com\\n\\n","response":"HTTP/1.1 200 OK"}]\n```',
        'v ```json\n{"confirmed": true, "severity": "high", "poc": "GET ...169.254..."}\n```',
        'r ```json\n{}\n```',
    ])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               max_hunts=5,
               phases=["recon", "fingerprint", "triage", "hunt", "validate", "report"])
    # the senior was dispatched on opus, with the enriched packet
    senior_prompt = next(c for c in provider.calls if "# ROLE: senior" in c)
    assert "timing diff on internal host" in senior_prompt     # consult signal carried
    assert provider.models[provider.calls.index(senior_prompt)] == MODEL_HEAVY
    # the continued hunt carried the senior's advice (select by the advice marker —
    # the ssrf skill context itself mentions 169.254.169.254, so filter on advice)
    rehunt = next(c for c in provider.calls if "SENIOR ADVICE" in c and "# ROLE: hunt" in c)
    assert "169.254.169.254" in rehunt     # the senior's recommended payload reached the hunter
    # the rehunt candidate got confirmed
    assert len(apex.state["confirmed"]) == 1


def test_consult_budget_blocks_second_lead(tmp_path):
    from amaterasu.agent.provider import FakeProvider
    def runner_fn(tool, target):
        import json
        return {"subfinder": _Res("a.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx"]})),
                "nuclei": _Res(""), "katana": _Res("")}.get(tool, _Res(""))
    # 1 host -> budget 1. Two suspected classes both emit a consult; only the first
    # gets a senior. Provider: triage(2 classes), hunt1->consult, senior, hunt1b->[],
    # hunt2->consult (no budget -> no senior, treated as no candidates), report.
    provider = FakeProvider([
        't ```json\n[{"host": "a.t.com", "suspected": '
        '[{"vuln_class":"ssrf","signal":"s1","confidence":0.9,"evidence":"e"},'
        '{"vuln_class":"idor","signal":"s2","confidence":0.8,"evidence":"e"}]}]\n```',
        'h ```json\n{"reason":"blocked","host":"a.t.com","vuln_class":"ssrf",'
        '"goal":"g","tried":["t"],"signal":"sig1","blockers":"b","question":"q"}\n```',
        's ```json\n{"assessment":"a","next_steps":[],"tool":"t","stop_if":"x","confidence":0.3}\n```',
        'h1b ```json\n[]\n```',
        'h2 ```json\n{"reason":"blocked","host":"a.t.com","vuln_class":"idor",'
        '"goal":"g","tried":["t"],"signal":"sig2","blockers":"b","question":"q"}\n```',
        'r ```json\n{}\n```',
    ])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               max_hunts=5)
    senior_calls = [c for c in provider.calls if "# ROLE: senior" in c]
    assert len(senior_calls) == 1            # budget 1 -> only one senior dispatch


def test_non_impact_reject_does_not_consult(tmp_path):
    from amaterasu.agent.provider import FakeProvider
    def runner_fn(tool, target):
        import json
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx"]})),
                "nuclei": _Res(""), "katana": _Res("")}.get(tool, _Res(""))
    # triage -> open-redirect (NOT an impact class); hunt -> candidate; validate rejects.
    # A non-impact rejection must NOT trigger the safety-net consult.
    provider = FakeProvider([
        't ```json\n[{"host": "api.t.com", "suspected": '
        '[{"vuln_class":"open-redirect","signal":"redir param","confidence":0.9,"evidence":"e"}]}]\n```',
        'h ```json\n[{"vuln_class":"open-redirect","url":"https://api.t.com/r","poc":"p","proof_note":"n"}]\n```',
        'v ```json\n{"confirmed": false, "severity": "low", "poc": "p"}\n```',
        'r ```json\n{}\n```',
    ])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               max_hunts=5)
    assert not any("# ROLE: senior" in c for c in provider.calls)   # no consult for non-impact
    assert apex.state["confirmed"] == []


def test_full_pipeline_with_models_and_consult_no_crash(tmp_path):
    from amaterasu.agent.provider import FakeProvider
    def runner_fn(tool, target):
        import json
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx", "react"]})),
                "nuclei": _Res("[CVE-2023-1234] [http] [high] https://api.t.com"),
                "katana": _Res("https://api.t.com/graphql\n")}.get(tool, _Res(""))
    provider = FakeProvider([])    # exhausted -> empty-json default for every call
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               max_hunts=4)        # default full pipeline, per-phase policy
    sd = apex.subdomain("api.t.com")
    assert sd.state["fingerprint"]["server"]["tech"]      # fingerprint ran
    assert sd.state["suspected"]                          # triage ran
    assert (tmp_path / "t.com" / "report.md").exists()    # report written (fallback)
    assert apex.state["confirmed"] == []                  # empty replies confirm nothing
    # nothing confirmed -> report phase spends no LLM call (deterministic fallback)
    assert not any("# ROLE: report" in c for c in provider.calls)
    assert "No confirmed findings" in (tmp_path / "t.com" / "report.md").read_text()


def test_recon_resume_skips_already_enumerated(tmp_path):
    # A second recon pass over the same engagement must not re-enumerate the zone
    # whose hosts are already in state (resume idempotency).
    calls = []
    def runner_fn(tool, target):
        if tool == "subfinder":
            calls.append(target)
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")
    for _ in range(2):
        run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
            provider=FakeProvider([]), runner_fn=runner_fn, query_fn=lambda t: [],
            phases=["recon"])
    assert calls == ["t.com"]      # subfinder ran exactly once across both passes


def test_recon_persists_tier_per_subdomain(tmp_path):
    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")
    provider = FakeProvider([])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon"])
    sub = next(s for s in apex.state["subdomains"] if s["host"] == "api.t.com")
    assert sub["tier"] == "core"      # enumerating apex_host itself


def test_fingerprint_default_tier_skips_internal(tmp_path):
    import json
    def runner_fn(tool, target):
        if tool == "subfinder" and target == "t.com":
            return _Res("api.t.com\n")
        if tool == "subfinder" and target == "zone.net":
            return _Res("box.zone.net\n")
        if tool == "httpx-fp":
            return _Res(json.dumps({"status_code": 200, "tech": ["nginx"]}))
        return _Res("")
    provider = FakeProvider([])
    apex = run("t.com", in_scope=["*.t.com", "*.zone.net"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "fingerprint"])      # default tier="core"
    core = apex.subdomain("api.t.com")
    internal = apex.subdomain("box.zone.net")
    assert core.state["fingerprint"]                  # core host fingerprinted
    assert internal.state["fingerprint"] == {}         # internal host skipped by default


def test_fingerprint_tier_all_processes_both(tmp_path):
    import json
    def runner_fn(tool, target):
        if tool == "subfinder" and target == "t.com":
            return _Res("api.t.com\n")
        if tool == "subfinder" and target == "zone.net":
            return _Res("box.zone.net\n")
        if tool == "httpx-fp":
            return _Res(json.dumps({"status_code": 200, "tech": ["nginx"]}))
        return _Res("")
    provider = FakeProvider([])
    apex = run("t.com", in_scope=["*.t.com", "*.zone.net"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "fingerprint"], tier="all")
    assert apex.subdomain("api.t.com").state["fingerprint"]
    assert apex.subdomain("box.zone.net").state["fingerprint"]


def test_fingerprint_skips_already_done_hosts(tmp_path):
    import json
    calls = []
    def runner_fn(tool, target):
        if tool == "subfinder":
            return _Res("api.t.com\n")
        if tool == "httpx-fp":
            calls.append(target)
            return _Res(json.dumps({"status_code": 200, "tech": ["nginx"]}))
        return _Res("")
    provider = FakeProvider([])
    base = tmp_path
    # first run fingerprints api.t.com
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=base, provider=provider,
        runner_fn=runner_fn, query_fn=lambda t: [], phases=["recon", "fingerprint"])
    assert len(calls) == 1
    # second run on the same state dir must not re-fingerprint it
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=base, provider=provider,
        runner_fn=runner_fn, query_fn=lambda t: [], phases=["recon", "fingerprint"])
    assert len(calls) == 1     # still 1 — skipped on the second pass


def test_fingerprint_workers_param_accepted(tmp_path):
    import json
    def runner_fn(tool, target):
        if tool == "subfinder":
            return _Res("api.t.com\n")
        if tool == "httpx-fp":
            return _Res(json.dumps({"status_code": 200, "tech": ["nginx"]}))
        return _Res("")
    provider = FakeProvider([])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "fingerprint"], fingerprint_workers=2)
    assert apex.subdomain("api.t.com").state["fingerprint"]


def test_two_confirmed_cves_both_get_hunted(tmp_path):
    """Regression: two confirmed CVEs on one host must each get a hunt dispatch.
    Before the fix, all cve-case items shared the same dedup key
    (url|param|vuln_class all identical), so the second CVE was silently skipped."""
    import json
    host = "vuln.t.com"
    apex_dir = tmp_path / "t.com"
    apex_dir.mkdir()
    sub_dir = apex_dir / host
    sub_dir.mkdir()

    # Pre-populate apex state so run(phases=["hunt"]) sees the subdomain.
    apex_state = {
        "name": "t.com", "phase": "init", "created": "2026-01-01T00:00:00Z",
        "scope": {"in": ["*.t.com"], "out": []},
        "subdomains": [{"host": host, "live": True, "tech": ["nginx"], "tier": "core"}],
        "intel": [], "confirmed": [],
    }
    (apex_dir / "state.json").write_text(json.dumps(apex_state))

    # Pre-populate subdomain state: fingerprint (so the host isn't skipped) +
    # two confirmed CVEs that would previously collide on the dedup key.
    cve_aa = {"cve_id": "CVE-AA", "verdict": "confirmed", "product": "nginx",
               "severity": "critical", "cvss": 9.8, "tier": "confirmed",
               "impact_vector": "rce", "exploit_links": [],
               "exploitation_steps": ["step1"], "poc": {"method": "GET", "path": "/"}}
    cve_bb = {"cve_id": "CVE-BB", "verdict": "confirmed", "product": "nginx",
               "severity": "high", "cvss": 8.0, "tier": "confirmed",
               "impact_vector": "rce", "exploit_links": [],
               "exploitation_steps": ["step2"], "poc": {"method": "POST", "path": "/"}}
    sub_state = {
        "host": host, "phase": "init", "surface": [],
        "fingerprint": {"status_code": 200,
                        "server": {"webserver": "nginx", "tech": ["nginx"], "versions": {}},
                        "client": {"frameworks": []}, "js": {"endpoints": []}},
        "suspected": [], "tested": [], "candidates": [], "confirmed": [],
        "definitive_cves": [cve_aa, cve_bb],
    }
    (sub_dir / "state.json").write_text(json.dumps(sub_state))

    # One canned hunt reply per CVE.
    provider = FakeProvider([
        'h1 ```json\n[{"vuln_class":"known-cve","url":"https://vuln.t.com/","poc":"p1"}]\n```',
        'h2 ```json\n[{"vuln_class":"known-cve","url":"https://vuln.t.com/","poc":"p2"}]\n```',
    ])
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=lambda tool, target: _Res(""),
        query_fn=lambda t: [],
        max_hunts=5,
        phases=["hunt"])

    hunt_calls = [c for c in provider.calls if "# ROLE: hunt" in c]
    assert any("CVE-AA" in c for c in hunt_calls), "CVE-AA was never hunted"
    assert any("CVE-BB" in c for c in hunt_calls), "CVE-BB was never hunted"


def test_cve_analyst_fires_on_fingerprinted_product_with_no_local_match(tmp_path, monkeypatch):
    # match_cves() -> [] (autouse _no_cve_corpus fixture), but the host's
    # fingerprint names a real product+version -> cve_analyst must still run
    # (staleness fallback), not skip silently like an unfingerprinted host.
    # This test specifically exercises that gate, so restore the REAL
    # fp_products (the autouse fixture forces it to [] for every other test).
    from amaterasu.agent.cve_match import _fp_products
    monkeypatch.setattr("amaterasu.agent.cve_match.fp_products", _fp_products)
    import json
    host = "vuln.t.com"
    apex_dir = tmp_path / "t.com"
    apex_dir.mkdir()
    sub_dir = apex_dir / host
    sub_dir.mkdir()

    apex_state = {
        "name": "t.com", "phase": "init", "created": "2026-01-01T00:00:00Z",
        "scope": {"in": ["*.t.com"], "out": []},
        "subdomains": [{"host": host, "live": True, "tech": ["nginx"], "tier": "core"}],
        "intel": [], "confirmed": [],
    }
    (apex_dir / "state.json").write_text(json.dumps(apex_state))

    sub_state = {
        "host": host, "phase": "init", "surface": [],
        "fingerprint": {"status_code": 200,
                        "server": {"webserver": "", "tech": [],
                                  "versions": {"nginx": "1.18.0"}},
                        "client": {"frameworks": []}, "js": {"endpoints": []}},
        "context_cves": [],   # match_cves() found nothing locally
        "suspected": [], "tested": [], "candidates": [], "confirmed": [],
    }
    (sub_dir / "state.json").write_text(json.dumps(sub_state))

    reply = '[{"cve_id": "CVE-2099-1", "verdict": "plausible"}]'
    provider = FakeProvider([reply])
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=lambda tool, target: _Res(""),
        query_fn=lambda t: [], phases=["cve_analyst"])

    result_state = json.loads((sub_dir / "state.json").read_text())
    assert result_state["definitive_cves"] == [{"cve_id": "CVE-2099-1", "verdict": "plausible"}]


def test_orchestrator_fp_products_reach_cve_analyst_payload(tmp_path, monkeypatch):
    """Seam test: the fingerprinted product name computed by the orchestrator's
    fp_products gate actually reaches run_cve_analyst's LLM payload end-to-end
    (not just unit-tested in isolation on each side of the seam)."""
    # This test specifically exercises the fp_products gate, so restore the
    # REAL fp_products (the autouse fixture forces it to [] for every other
    # test in this file to prevent an unrelated extra cve_analyst call).
    from amaterasu.agent.cve_match import _fp_products
    monkeypatch.setattr("amaterasu.agent.cve_match.fp_products", _fp_products)
    import json
    host = "vuln2.t.com"
    apex_dir = tmp_path / "t.com"
    apex_dir.mkdir()
    sub_dir = apex_dir / host
    sub_dir.mkdir()

    apex_state = {
        "name": "t.com", "phase": "init", "created": "2026-01-01T00:00:00Z",
        "scope": {"in": ["*.t.com"], "out": []},
        "subdomains": [{"host": host, "live": True, "tech": ["nginx"], "tier": "core"}],
        "intel": [], "confirmed": [],
    }
    (apex_dir / "state.json").write_text(json.dumps(apex_state))

    sub_state = {
        "host": host, "phase": "init", "surface": [],
        "fingerprint": {"status_code": 200,
                        "server": {"webserver": "", "tech": [],
                                  "versions": {"nginx": "1.18.0"}},
                        "client": {"frameworks": []}, "js": {"endpoints": []}},
        "context_cves": [],
        "suspected": [], "tested": [], "candidates": [], "confirmed": [],
    }
    (sub_dir / "state.json").write_text(json.dumps(sub_state))

    reply = '[{"cve_id": "CVE-2099-2", "verdict": "plausible"}]'
    provider = FakeProvider([reply])
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=lambda tool, target: _Res(""),
        query_fn=lambda t: [], phases=["cve_analyst"])

    assert len(provider.calls) == 1
    sent = provider.calls[0]
    assert "nginx" in sent and "1.18.0" in sent


def test_fingerprint_one_host_error_does_not_abort_others(tmp_path):
    # one host's runner_fn raises (e.g. subprocess timeout/IO error) -- this must
    # not abort the ex.map loop / crash run(); the other host must still be
    # fingerprinted, and the failing host must end up with an empty fingerprint
    # (so it's naturally retried by the skip-if-already-fingerprinted logic).
    import json
    def runner_fn(tool, target):
        if tool == "subfinder" and target == "t.com":
            return _Res("good.t.com\nbad.t.com\n")
        if tool == "httpx-fp":
            if target == "https://bad.t.com":
                raise RuntimeError("simulated subprocess failure")
            return _Res(json.dumps({"status_code": 200, "tech": ["nginx"]}))
        return _Res("")
    provider = FakeProvider([])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "fingerprint"])
    good = apex.subdomain("good.t.com")
    bad = apex.subdomain("bad.t.com")
    assert good.state["fingerprint"]                  # unaffected host still fingerprinted
    assert "nginx" in good.state["fingerprint"]["server"]["tech"]
    assert bad.state["fingerprint"] == {}              # failing host left empty, not crashed
