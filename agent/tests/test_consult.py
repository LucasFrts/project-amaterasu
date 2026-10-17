# amaterasu/agent/tests/test_consult.py
import pytest

from amaterasu.agent.consult import (is_consult, validate_request,
                                     situation_key, ConsultLedger)


@pytest.fixture(autouse=True)
def _reachable_by_default(monkeypatch):
    """S0 (Task 3): the hunt loop fires a real GET (host_budget.probe_reachable)
    before a host's first lead, via replay_mod.build_send_fn() unless the run()
    call injects reachability_send_fn itself. This file's end-to-end tests run
    with no egress proxy up, so the real probe would fail-closed and abandon
    every host before any hunt runs. Default the probe to reachable everywhere;
    a test that wants to exercise unreachable behavior passes its own
    reachability_send_fn explicitly and this fixture no longer matters to it."""
    from amaterasu.agent import replay as replay_mod
    monkeypatch.setattr(
        replay_mod, "build_send_fn",
        lambda *a, **k: (lambda m, u, h, b: {"status": 200, "headers": {}, "body": ""}))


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
# Family 2 / Task 2.3 (SP-D): cve_analyst / senior-consult budget coordination.
# Hosts cve_analyst already actually ran on (real local-CVE candidates/
# fingerprinted products) proportionally shrink the senior-consult budget,
# floored at the existing max(1, ...).
# ---------------------------------------------------------------------------

def test_consult_budget_shrinks_with_cve_analyst_hosts():
    from amaterasu.agent.config import consult_budget

    base = consult_budget(100)
    reduced = consult_budget(100, cve_analyst_hosts=50)
    assert reduced < base
    assert reduced >= 1   # existing max(1, ...) floor preserved


def test_consult_budget_defaults_unchanged_without_cve_analyst_hosts():
    from amaterasu.agent.config import consult_budget

    assert consult_budget(100, cve_analyst_hosts=0) == consult_budget(100)


def test_ledger_budget_shrinks_with_cve_analyst_hosts():
    led_plain = ConsultLedger(live_hosts=100)
    led_reduced = ConsultLedger(live_hosts=100, cve_analyst_hosts=50)
    assert led_reduced.remaining < led_plain.remaining
    assert led_reduced.remaining >= 1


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
        # payload_smith (ssrf is a PAYLOAD_CLASSES member -> forge dispatches once
        # before the hunt call below; empty scenarios keeps the hunt body untouched).
        '```json\n[]\n```',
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
        # payload_smith (ssrf is a PAYLOAD_CLASSES member -> forge dispatches once
        # before the hunt call below; empty scenarios keeps the hunt body untouched).
        '```json\n[]\n```',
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
        # payload_smith (ssrf is a PAYLOAD_CLASSES member -> forge dispatches once
        # before the hunt call below; the forge cache is preseeded separately from
        # the consult cache, so this dispatch is NOT a cache hit and still fires).
        '```json\n[]\n```',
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


