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


class _Recorder:
    """Fake run_agent: returns scripted replies in order."""
    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = 0
    def __call__(self, role, body, in_scope, **kw):
        self.calls += 1
        return {"role": role, "raw": "", "data": self.replies.pop(0)}


def test_extension_stops_when_on_lap_returns_false():
    # two 'continue' then a candidate; on_lap allows lap 1, denies lap 2
    replies = [{"status": "continue", "carry_forward": "a"},
               {"status": "continue", "carry_forward": "b"},
               [{"vuln_class": "xss"}]]
    ra = _Recorder(replies)
    seen = []
    def on_lap(carry, i):
        seen.append((carry, i))
        return i < 1  # allow only the first extension
    out = run_hunt(lambda c: "body", ["h"], provider=None, model="m",
                   max_turns=40, lap_turns=10, compaction=True,
                   on_lap=on_lap, run_agent=ra)
    # on_lap is consulted after every lap that emitted 'continue' (per the
    # brief's Interfaces contract): lap 0's reply ("a") earns an extension,
    # lap 1's reply ("b") is denied one, so the chain stops there — the 3rd
    # scripted reply (the candidate list) is never reached.
    assert seen == [("a", 0), ("b", 1)]
    assert ra.calls == 2             # initial lap + one extension, then stopped


def test_lead_lap_cap_bounds_runaway():
    replies = [{"status": "continue", "carry_forward": str(i)} for i in range(50)]
    ra = _Recorder(replies)
    out = run_hunt(lambda c: "body", ["h"], provider=None, model="m",
                   max_turns=999, lap_turns=10, compaction=True,
                   on_lap=lambda c, i: True, lead_lap_cap=3, run_agent=ra)
    assert ra.calls == 3             # hard ceiling, even though on_lap always True
