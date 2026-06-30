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
