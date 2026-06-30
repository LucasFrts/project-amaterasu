from amaterasu.agent.hunt_runner import extract_carry_forward, run_hunt
from amaterasu.agent.consult import is_consult
from amaterasu.agent.provider import FakeProvider


def _body_recorder():
    seen = []
    def body_fn(carry):
        seen.append(carry)
        return f"HUNT BODY carry={carry!r}"
    return body_fn, seen


def test_extract_carry_forward_only_on_continue():
    assert extract_carry_forward({"status": "continue", "carry_forward": "next"}) == "next"
    assert extract_carry_forward({"status": "continue", "carry_forward": "  "}) is None
    assert extract_carry_forward({"status": "continue"}) is None        # missing field
    assert extract_carry_forward([{"vuln_class": "ssrf"}]) is None        # candidate list
    assert extract_carry_forward({"reason": "blocked"}) is None          # consult


def test_compaction_off_runs_single_session_with_full_budget():
    prov = FakeProvider(['```json\n[]\n```'])
    body_fn, seen = _body_recorder()
    run_hunt(body_fn, ["*.t.com"], provider=prov, model="m", max_turns=40,
             lap_turns=10, compaction=False)
    assert len(prov.calls) == 1
    assert seen == [None]
    assert prov.last_kwargs["max_turns"] == 40        # one session, full budget


def test_single_session_when_budget_fits_one_lap():
    # Even with compaction on, a budget that fits one lap stays a single session.
    prov = FakeProvider(['```json\n[]\n```'])
    body_fn, seen = _body_recorder()
    run_hunt(body_fn, ["*.t.com"], provider=prov, model="m", max_turns=10,
             lap_turns=10, compaction=True)
    assert len(prov.calls) == 1
    assert prov.last_kwargs["max_turns"] == 10


def test_continue_then_candidate_threads_carry_forward():
    prov = FakeProvider([
        '```json\n{"status":"continue","carry_forward":"found /api/v3, testing ssrf next"}\n```',
        '```json\n[{"vuln_class":"ssrf","url":"https://api.t.com/","poc":"p"}]\n```',
    ])
    body_fn, seen = _body_recorder()
    res = run_hunt(body_fn, ["*.t.com"], provider=prov, model="m", max_turns=40,
                   lap_turns=10, compaction=True)
    assert len(prov.calls) == 2
    # lap 1 had no carry; lap 2 was seeded with the carry-forward summary
    assert seen == [None, "found /api/v3, testing ssrf next"]
    # each lap ran with the small per-lap budget, not the full 40
    assert prov.last_kwargs["max_turns"] == 10
    # the final candidate reply is returned to the orchestrator
    assert res["data"] == [{"vuln_class": "ssrf", "url": "https://api.t.com/", "poc": "p"}]


def test_consult_request_stops_the_chain_immediately():
    prov = FakeProvider([
        '```json\n{"reason":"blocked","signal":"waf","tried":["a","b"]}\n```',
        '```json\n[]\n```',        # must NOT be reached
    ])
    body_fn, seen = _body_recorder()
    res = run_hunt(body_fn, ["*.t.com"], provider=prov, model="m", max_turns=40,
                   lap_turns=10, compaction=True)
    assert len(prov.calls) == 1            # stopped on the consult request
    assert is_consult(res["data"])


def test_chain_capped_at_ceil_budget_over_lap_turns():
    # All laps ask to continue -> the chain still stops at ceil(40/10) = 4 laps.
    prov = FakeProvider(['```json\n{"status":"continue","carry_forward":"c"}\n```'] * 10)
    body_fn, seen = _body_recorder()
    run_hunt(body_fn, ["*.t.com"], provider=prov, model="m", max_turns=40,
             lap_turns=10, compaction=True)
    assert len(prov.calls) == 4
