# amaterasu/agent/tests/test_consult.py
from amaterasu.agent.consult import (is_consult, validate_request,
                                     situation_key, ConsultLedger)


def _req(**kw):
    base = {"reason": "strong_candidate", "host": "api.t.com", "vuln_class": "ssrf",
            "signal": "url param reflected", "tried": ["GET /x -> 200"]}
    base.update(kw)
    return base


def test_is_consult_detects_reason_or_status():
    assert is_consult({"reason": "blocked"}) is True
    assert is_consult({"status": "consult"}) is True
    assert is_consult([{"vuln_class": "ssrf"}]) is False     # candidate list
    assert is_consult({"vuln_class": "ssrf", "url": "x"}) is False
    assert is_consult(None) is False


def test_validate_request_whitelist_and_evidence_bar():
    assert validate_request(_req()) == "strong_candidate"
    assert validate_request(_req(reason="bogus")) is None       # not whitelisted
    assert validate_request(_req(signal="")) is None            # no concrete signal
    assert validate_request(_req(tried=[])) is None             # nothing tried
    assert validate_request("nope") is None


def test_situation_key_stable_and_specific():
    assert situation_key(_req()) == situation_key(_req())
    assert situation_key(_req()) != situation_key(_req(vuln_class="idor"))


def test_ledger_budget_and_per_lead_cap():
    led = ConsultLedger(live_hosts=6)        # budget = 2
    assert led.remaining == 2
    assert led.admit("lead-a", _req()) is True
    led.record("lead-a")
    assert led.admit("lead-a", _req()) is False     # per-lead cap = 1
    assert led.admit("lead-b", _req()) is True
    led.record("lead-b")
    assert led.remaining == 0
    assert led.admit("lead-c", _req()) is False     # budget exhausted


def test_ledger_rejects_inadmissible_request():
    led = ConsultLedger(live_hosts=100)
    assert led.admit("lead-a", _req(reason="bogus")) is False
    assert led.admit("lead-a", _req(signal="")) is False


def test_ledger_cache_roundtrip():
    led = ConsultLedger(live_hosts=5)
    assert led.cache_get(_req()) is None
    led.cache_put(_req(), {"assessment": "real"})
    assert led.cache_get(_req())["assessment"] == "real"


# ---------------------------------------------------------------------------
# Task 5: consult events from the senior layer (end-to-end through run())
# ---------------------------------------------------------------------------

def test_consult_emits_consult_event(tmp_path):
    from amaterasu.agent.orchestrator import run
    from amaterasu.agent.provider import FakeProvider
    from amaterasu.agent.telemetry import parse_events

    class _Res:
        def __init__(self, out): self.stdout = out

    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")

    provider = FakeProvider([
        # hunt -> a consult request (admissible: whitelisted reason + signal + tried)
        '```json\n{"reason":"blocked","host":"api.t.com","vuln_class":"ssrf",'
        '"signal":"500 on payload","tried":["curl x"],"question":"how bypass?"}\n```',
        # senior -> advice
        '```json\n{"assessment":"try a DNS rebinding bypass","next_step":"use collaborator"}\n```',
        # continued hunt with advice -> no candidates
        '```json\n[]\n```',
    ])
    seed = [{"url": "https://api.t.com/x", "param": "u", "vuln_class": "ssrf", "impact_tier": 1}]
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               seed_surface=seed, max_hunts=4, phases=["recon", "hunt"])

    recs = parse_events(apex.dir / "events.jsonl")
    consult = [r for r in recs if r["type"] == "consult"]
    assert consult, "expected a consult event"
    assert consult[0]["detail"]["reason"] == "blocked"
    assert "advice_summary" in consult[0]["detail"]
    assert consult[0]["host"] == "api.t.com"


# ---------------------------------------------------------------------------
# Task 20: durable consult cache + cache_hit on the consult event
# ---------------------------------------------------------------------------

def test_consult_cache_persists_across_instances(tmp_path):
    p = tmp_path / "consult-cache.json"
    req = {"host": "map.x", "vuln_class": "ssrf", "signal": "param url= reflected"}
    led1 = ConsultLedger(10, cache_path=p)
    assert led1.cache_get(req) is None
    led1.cache_put(req, {"advice": "try gopher"})
    led2 = ConsultLedger(10, cache_path=p)        # new ledger over same path (session restart)
    assert led2.cache_get(req) == {"advice": "try gopher"}


def test_consult_cache_none_path_is_in_memory_only(tmp_path):
    req = {"host": "a.x", "vuln_class": "xss", "signal": "s"}
    led = ConsultLedger(10)                        # no path
    led.cache_put(req, {"advice": "x"})
    assert ConsultLedger(10).cache_get(req) is None   # nothing persisted


def test_consult_event_carries_cache_hit_false_on_fresh(tmp_path):
    from amaterasu.agent.orchestrator import run
    from amaterasu.agent.provider import FakeProvider
    from amaterasu.agent.telemetry import parse_events

    class _Res:
        def __init__(self, out): self.stdout = out

    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")

    provider = FakeProvider([
        '```json\n{"reason":"blocked","host":"api.t.com","vuln_class":"ssrf",'
        '"signal":"500 on payload","tried":["curl x"],"question":"how bypass?"}\n```',
        '```json\n{"assessment":"try a bypass"}\n```',
        '```json\n[]\n```',
    ])
    seed = [{"url": "https://api.t.com/x", "param": "u", "vuln_class": "ssrf", "impact_tier": 1}]
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               seed_surface=seed, max_hunts=4, phases=["recon", "hunt"])
    consult = [r for r in parse_events(apex.dir / "events.jsonl") if r["type"] == "consult"]
    assert consult and consult[0]["detail"]["cache_hit"] is False
    # a real dispatch wrote the advice through to the durable cache file
    assert (apex.dir / "consult-cache.json").exists()


def test_consult_event_cache_hit_true_when_preseeded(tmp_path):
    from amaterasu.agent.orchestrator import run
    from amaterasu.agent.provider import FakeProvider
    from amaterasu.agent.consult import situation_key
    from amaterasu.agent.telemetry import parse_events
    import json as _json

    class _Res:
        def __init__(self, out): self.stdout = out

    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")

    req = {"host": "api.t.com", "vuln_class": "ssrf", "signal": "500 on payload"}
    apex_dir = tmp_path / "t.com"; apex_dir.mkdir()
    (apex_dir / "consult-cache.json").write_text(
        _json.dumps({situation_key(req): {"assessment": "cached advice"}}))

    # No senior response scripted: a cache hit must NOT dispatch the senior.
    provider = FakeProvider([
        '```json\n{"reason":"blocked","host":"api.t.com","vuln_class":"ssrf",'
        '"signal":"500 on payload","tried":["curl x"],"question":"how?"}\n```',
        '```json\n[]\n```',     # continued hunt (after cached advice)
    ])
    seed = [{"url": "https://api.t.com/x", "param": "u", "vuln_class": "ssrf", "impact_tier": 1}]
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               seed_surface=seed, max_hunts=4, phases=["recon", "hunt"])
    consult = [r for r in parse_events(apex.dir / "events.jsonl") if r["type"] == "consult"]
    assert consult and consult[0]["detail"]["cache_hit"] is True


# ---------------------------------------------------------------------------
# Task 5: Fable shadow-senior wiring (off by default; never feeds back into hunt)
import json as _json
from amaterasu.agent import orchestrator as orch
from amaterasu.agent.consult_shadow import ShadowRunner
from amaterasu.agent.provider import FakeProvider as _FakeProvider


def _fable_stream(assessment):
    return _json.dumps({"type": "result", "is_error": False,
                        "result": f"```json\n{{\"assessment\":\"{assessment}\"}}\n```",
                        "total_cost_usd": 0.01}) + "\n"


def _consult_call_args(tmp_path, shadow):
    apex_dir = tmp_path / "t.com"
    apex_dir.mkdir(parents=True)
    provider = _FakeProvider([
        "```json\n{\"assessment\":\"ds-advice\",\"next_probe\":"
        "{\"request\":\"GET /x\",\"expect\":\"200\"}}\n```",   # senior
        "```json\n[]\n```",                                       # continued hunt
    ])
    apex = orch.Apex(apex_dir)
    apex.add_subdomain("t.com", live=True, tech=[], tier="core")
    sd = apex.subdomain("t.com")
    sd.state["fingerprint"] = {"server": "nginx"}
    sd.save()
    ledger = orch.consult_mod.ConsultLedger(1, cache_path=apex_dir / "cc.json")
    item = {"url": "https://t.com/x", "vuln_class": "ssrf", "seed": None, "case": "root"}
    req = {"reason": "blocked", "signal": "reflected", "tried": ["GET /x"],
           "host": "t.com", "vuln_class": "ssrf"}
    elog = orch.EventLog(apex_dir)
    kwargs = {"session": None}
    if shadow is not None:
        kwargs["shadow"] = shadow
    orch._run_consult(item, req, "lead-1", apex, {"host": "t.com"}, sd, ledger,
                      "deepseek-v4-pro", ["t.com"], provider,
                      (lambda phase, **kw: "deepseek-v4-pro"), [],
                      (lambda p: None), elog, **kwargs)
    return apex_dir


def test_run_consult_submits_shadow(tmp_path):
    """When a shadow runner is passed, a real consult writes a paired record;
    the hunt's own return value is unchanged (shadow output not fed back)."""
    apex_dir = tmp_path / "t.com"
    apex_dir.mkdir(parents=True)
    shadow = ShadowRunner(apex_dir / "consults.jsonl",
                          run_fn=lambda body, **kw: _fable_stream("fb-advice"))
    provider = _FakeProvider([
        "```json\n{\"assessment\":\"ds-advice\",\"next_probe\":"
        "{\"request\":\"GET /x\",\"expect\":\"200\"}}\n```",
        "```json\n[]\n```",
    ])
    apex = orch.Apex(apex_dir)
    apex.add_subdomain("t.com", live=True, tech=[], tier="core")
    sd = apex.subdomain("t.com")
    sd.state["fingerprint"] = {"server": "nginx"}
    sd.save()
    ledger = orch.consult_mod.ConsultLedger(1, cache_path=apex_dir / "cc.json")
    item = {"url": "https://t.com/x", "vuln_class": "ssrf", "seed": None, "case": "root"}
    req = {"reason": "blocked", "signal": "reflected", "tried": ["GET /x"],
           "host": "t.com", "vuln_class": "ssrf"}
    elog = orch.EventLog(apex_dir)
    orch._run_consult(item, req, "lead-1", apex, {"host": "t.com"}, sd, ledger,
                      "deepseek-v4-pro", ["t.com"], provider,
                      (lambda phase, **kw: "deepseek-v4-pro"), [],
                      (lambda p: None), elog, shadow=shadow)
    shadow.join(timeout=5.0)
    recs = [_json.loads(l) for l in (apex_dir / "consults.jsonl").read_text().splitlines() if l.strip()]
    ds = [r for r in recs if r.get("kind") != "fable_update"][0]
    fu = [r for r in recs if r.get("kind") == "fable_update"][0]
    assert ds["deepseek"]["advice"]["assessment"] == "ds-advice"
    assert fu["fable"]["advice"]["assessment"] == "fb-advice"


def test_run_consult_no_shadow_writes_nothing(tmp_path):
    apex_dir = _consult_call_args(tmp_path, None)
    assert not (apex_dir / "consults.jsonl").exists()


def test_run_consult_shadow_submit_failure_never_breaks_hunt(tmp_path):
    """The hard invariant: a shadow whose submit() raises (e.g. thread
    exhaustion) must NOT propagate into the hunt — _run_consult swallows it
    and still returns the continued-hunt result."""
    apex_dir = tmp_path / "t.com"
    apex_dir.mkdir(parents=True)
    provider = _FakeProvider([
        "```json\n{\"assessment\":\"ds\"}\n```",   # senior
        "```json\n[]\n```",                          # continued hunt
    ])
    apex = orch.Apex(apex_dir)
    apex.add_subdomain("t.com", live=True, tech=[], tier="core")
    sd = apex.subdomain("t.com")
    sd.state["fingerprint"] = {}
    sd.save()
    ledger = orch.consult_mod.ConsultLedger(1, cache_path=apex_dir / "cc.json")
    item = {"url": "https://t.com/x", "vuln_class": "ssrf", "seed": None, "case": "root"}
    req = {"reason": "blocked", "signal": "s", "tried": ["x"],
           "host": "t.com", "vuln_class": "ssrf"}
    elog = orch.EventLog(apex_dir)

    class _BoomShadow:
        def submit(self, **kw):
            raise RuntimeError("can't start new thread")

    out = orch._run_consult(item, req, "lead-1", apex, {"host": "t.com"}, sd, ledger,
                            "deepseek-v4-pro", ["t.com"], provider,
                            (lambda phase, **kw: "deepseek-v4-pro"), [],
                            (lambda p: None), elog, shadow=_BoomShadow())
    assert out == []   # hunt completed normally despite the shadow blowing up
