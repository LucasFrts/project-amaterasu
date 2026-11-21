from amaterasu.agent.hunt_runner import (_raw_shows_response, extract_carry_forward,
                                         reply_surface_reached, run_hunt)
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


# ── FIX 6: deterministic early cut at the first checkpoint ───────────────────

class _TimedRecorder(_Recorder):
    """_Recorder that also reports per-lap turns_used, as run_agent does, and records caps."""
    def __init__(self, replies, turns=()):
        super().__init__(replies)
        self.turns = list(turns)
        self.caps = []
    def __call__(self, role, body, in_scope, **kw):
        self.caps.append(kw.get("max_turns"))
        out = super().__call__(role, body, in_scope, **kw)
        if self.turns:
            out["turns_used"] = self.turns.pop(0)
        return out


def test_early_cut_fires_when_no_surface_after_first_lap():
    # raw="" is intentional here: the fake provider never populates `raw` (matching a lap
    # with no narration at all — the genuinely-stuck case), so the raw-text scan is False.
    ra = _TimedRecorder([{"status": "continue", "carry_forward": "tried a 404 guess"}])
    out = run_hunt(lambda c: "body", ["h"], provider=None, model="m", max_turns=11,
                   lap_turns=10, compaction=True, early_cut_after=5, run_agent=ra)
    assert ra.calls == 1                                   # cut after the first checkpoint
    assert ra.caps == [5]                                  # first lap capped at the threshold
    assert out["data"]["kill_reason"] == "surface_unreached_early_cut"


def test_early_cut_does_not_fire_when_surface_reached():
    ra = _Recorder([{"status": "continue", "surface_reached": True, "carry_forward": "found /api"},
                    [{"vuln_class": "ssrf", "url": "https://h/"}]])
    out = run_hunt(lambda c: "body", ["h"], provider=None, model="m", max_turns=11,
                   lap_turns=10, compaction=True, early_cut_after=5, run_agent=ra)
    assert ra.calls == 2                                   # chain proceeds to lap 2
    assert out["data"] == [{"vuln_class": "ssrf", "url": "https://h/"}]


def test_early_cut_does_not_fire_on_terminal_candidate():
    cand = [{"vuln_class": "xss", "url": "https://h/x", "response": "HTTP/1.1 200 OK"}]
    ra = _Recorder([cand])
    out = run_hunt(lambda c: "body", ["h"], provider=None, model="m", max_turns=11,
                   lap_turns=10, compaction=True, early_cut_after=5, run_agent=ra)
    assert ra.calls == 1
    assert out["data"] == cand                              # candidate intact
    assert not (isinstance(out["data"], dict) and "kill_reason" in out["data"])


def test_early_cut_respects_disabled_flag():
    # early_cut_after=None -> the legacy lap-chain: the no-surface continue gets lap 2.
    ra = _Recorder([{"status": "continue", "carry_forward": "x"}, [{"vuln_class": "xss"}]])
    out = run_hunt(lambda c: "body", ["h"], provider=None, model="m", max_turns=11,
                   lap_turns=10, compaction=True, early_cut_after=None, run_agent=ra)
    assert ra.calls == 2
    assert out["data"] == [{"vuln_class": "xss"}]


def test_early_cut_needs_compaction():
    # Compaction off: the hunter is never offered 'continue', so the early cut must not
    # truncate the lead — it keeps the single full-budget session.
    ra = _TimedRecorder([[{"vuln_class": "xss"}]])
    run_hunt(lambda c: "body", ["h"], provider=None, model="m", max_turns=11,
             lap_turns=10, compaction=False, early_cut_after=5, run_agent=ra)
    assert ra.caps == [11]


def test_early_cut_turns_used_accounting():
    # The cut lap spent ~early_cut_after turns; turns_used reflects that, not max_turns.
    ra = _TimedRecorder([{"status": "continue", "carry_forward": "x"}], turns=[5])
    out = run_hunt(lambda c: "body", ["h"], provider=None, model="m", max_turns=11,
                   lap_turns=10, compaction=True, early_cut_after=5, run_agent=ra)
    assert out["turns_used"] == 5
    ra2 = _TimedRecorder([{"status": "continue", "surface_reached": True, "carry_forward": "a"},
                          [{"vuln_class": "xss"}]], turns=[5, 4])
    out2 = run_hunt(lambda c: "body", ["h"], provider=None, model="m", max_turns=11,
                    lap_turns=10, compaction=True, early_cut_after=5, run_agent=ra2)
    assert out2["turns_used"] == 9


# ── FIX 7: a lead's cumulative lap wall-clock is bounded ─────────────────────

class _FakeClock:
    """Stand-in for the `time` module: each monotonic() read advances by `step` seconds."""
    def __init__(self, step):
        self.now, self.step = 0.0, step
    def monotonic(self):
        self.now += self.step
        return self.now


def test_lap_chain_stops_on_wall_clock_even_with_lap_budget_remaining(monkeypatch):
    from amaterasu.agent import config as _cfg
    from amaterasu.agent import hunt_runner as _hr
    monkeypatch.setattr(_cfg, "HUNT_LEAD_WALL_CAP_S", 600)
    monkeypatch.setattr(_hr, "time", _FakeClock(step=400))   # each lap costs 400s of wall
    # Legacy lap-chain (no early cut): 40 turns / 10-turn laps would allow 4 laps.
    ra = _Recorder([{"status": "continue", "carry_forward": str(i)} for i in range(10)])
    run_hunt(lambda c: "body", ["h"], provider=None, model="m", max_turns=40,
             lap_turns=10, compaction=True, run_agent=ra)
    assert ra.calls == 2                                    # 2 laps = 800s >= 600s cap


def test_early_cut_chain_stops_on_wall_clock_even_with_lap_budget_remaining(monkeypatch):
    from amaterasu.agent import config as _cfg
    from amaterasu.agent import hunt_runner as _hr
    monkeypatch.setattr(_cfg, "HUNT_LEAD_WALL_CAP_S", 600)
    monkeypatch.setattr(_hr, "time", _FakeClock(step=400))
    ra = _Recorder([{"status": "continue", "surface_reached": True, "carry_forward": str(i)}
                    for i in range(10)])
    run_hunt(lambda c: "body", ["h"], provider=None, model="m", max_turns=40,
             lap_turns=10, compaction=True, early_cut_after=5, run_agent=ra)
    assert ra.calls == 2


class _RawRecorder(_Recorder):
    """_Recorder that also sets the lap's full text (`raw`) per call, as run_agent does."""
    def __init__(self, replies, raws):
        super().__init__(replies)
        self.raws = list(raws)
    def __call__(self, role, body, in_scope, **kw):
        out = super().__call__(role, body, in_scope, **kw)
        out["raw"] = self.raws.pop(0)
        return out


def test_early_cut_does_not_fire_on_raw_text_response_signal():
    # Production-shaped continue: data is exactly {status, carry_forward}; the only
    # outcome evidence is the prose wrapping the JSON, which lives in `raw`.
    ra = _RawRecorder(
        [{"status": "continue", "carry_forward": "reached /api, ssrf next"},
         [{"vuln_class": "ssrf", "url": "https://h/"}]],
        ["sent GET /api -> HTTP/1.1 200 OK with a JSON array",
         "final lap"])
    out = run_hunt(lambda c: "body", ["h"], provider=None, model="m", max_turns=11,
                   lap_turns=10, compaction=True, early_cut_after=5, run_agent=ra)
    assert ra.calls == 2                       # not cut — raw text showed real surface
    assert out["data"] == [{"vuln_class": "ssrf", "url": "https://h/"}]


def test_raw_shows_response_waf_block_excluded():
    # A WAF/edge block page in the lap text must not count as reachable surface,
    # even though the raw-text scan itself is what matched the status line.
    raw = "sent GET /admin -> HTTP/1.1 403 Forbidden, cloudflare challenge page"
    assert _raw_shows_response(raw) is False
    assert reply_surface_reached({"status": "continue", "carry_forward": "x"}, raw) is False


def test_raw_shows_response_requires_outcome_not_bare_number():
    # Incidental digits (turn counts, ports) with no status line or outcome word: no signal.
    assert _raw_shows_response("turn 3 of 5, trying port 8080 next") is False
    assert _raw_shows_response("") is False


# ── Conversion-ceiling fix: impact-class-aware early cut (2026-11-21) ─────────
# Evidence (19% eval, sha 64f95da): the flat 5-turn first checkpoint force-concluded
# 36 `no_candidate` leads (all at turns_used==6) before they reached their 18/20/26
# budget; 10 had already REACHED surface (momentum). High-value classes now get a
# larger first checkpoint + a one-shot extension; low-value classes keep the cut.

from amaterasu.agent import config as _cfg
from amaterasu.agent.config import (early_cut_after_for, is_early_cut_impact_class,
                                    HUNT_EARLY_CUT_AFTER_TURNS_IMPACT)


def test_early_cut_after_for_impact_vs_lowvalue():
    base = 5
    # high-value / impact classes earn the larger checkpoint (normalized names too)
    for vc in ("idor", "business-logic", "deserialization", "ssrf", "rce",
               "nosqli", "IDOR", "NoSQLi", "ato"):
        assert early_cut_after_for(vc, base) == HUNT_EARLY_CUT_AFTER_TURNS_IMPACT, vc
        assert is_early_cut_impact_class(vc) is True, vc
    # low-value / unknown classes keep the aggressive base cut
    for vc in ("open-redirect", "host-header", "clickjacking", "csrf", None, ""):
        assert early_cut_after_for(vc, base) == base, vc
        assert is_early_cut_impact_class(vc) is False, vc
    # cut disabled (base None) always passes through
    assert early_cut_after_for("idor", None) is None


def test_impact_class_first_lap_uses_larger_checkpoint():
    # An impact-class momentum lead (surface reached) must NOT be capped at 5 turns:
    # its first lap runs to the larger impact checkpoint, so it has room to convert.
    ra = _TimedRecorder([{"status": "continue", "surface_reached": True, "carry_forward": "found /api/users/1"},
                         [{"vuln_class": "idor", "url": "https://h/api/users/2"}]])
    out = run_hunt(lambda c: "body", ["h"], provider=None, model="m", max_turns=26,
                   lap_turns=10, compaction=True, early_cut_after=5, vuln_class="idor",
                   run_agent=ra)
    assert ra.caps[0] == HUNT_EARLY_CUT_AFTER_TURNS_IMPACT   # first lap NOT 5
    assert ra.calls == 2
    assert out["data"] == [{"vuln_class": "idor", "url": "https://h/api/users/2"}]


def test_lowvalue_class_keeps_tight_first_lap_and_is_cut():
    # A low-value lead with no surface is still cut at the tight 5-turn checkpoint.
    ra = _TimedRecorder([{"status": "continue", "carry_forward": "guessed a 404 route"}])
    out = run_hunt(lambda c: "body", ["h"], provider=None, model="m", max_turns=20,
                   lap_turns=10, compaction=True, early_cut_after=5,
                   vuln_class="open-redirect", run_agent=ra)
    assert ra.caps == [5]                                    # tight first lap, unchanged
    assert ra.calls == 1
    assert out["data"]["kill_reason"] == "surface_unreached_early_cut"


def test_impact_class_momentum_lead_not_forced_to_conclude_at_turn5():
    # THE conversion-ceiling bug: a momentum impact lead (reached surface) must get its
    # larger first lap, not a 5-turn force-conclude. Here the lead reaches surface at the
    # checkpoint and keeps developing across the larger lap; the first-lap cap proves the
    # agent was NOT truncated to the tight 5-turn threshold.
    ra = _TimedRecorder([{"status": "continue", "surface_reached": True,
                          "carry_forward": "reached /api/baskets/1, testing cross-account access"},
                         [{"vuln_class": "idor", "url": "https://h/api/baskets/2"}]])
    out = run_hunt(lambda c: "body", ["h"], provider=None, model="m", max_turns=26,
                   lap_turns=10, compaction=True, early_cut_after=5, vuln_class="business-logic",
                   run_agent=ra)
    assert ra.caps[0] == HUNT_EARLY_CUT_AFTER_TURNS_IMPACT   # first lap = larger checkpoint
    assert ra.caps[0] > 5                                     # NOT the tight force-conclude cap
    assert ra.calls == 2
    assert out["data"] == [{"vuln_class": "idor", "url": "https://h/api/baskets/2"}]


def test_impact_class_no_surface_still_cut_cost_guard_holds():
    # Cost guard: an impact class that reaches NO surface is still cut at its (larger)
    # checkpoint — the fix buys more room, it does not disable the cut for impact leads.
    ra = _TimedRecorder([{"status": "continue", "carry_forward": "guessed /api/foo, 404"}])
    out = run_hunt(lambda c: "body", ["h"], provider=None, model="m", max_turns=26,
                   lap_turns=10, compaction=True, early_cut_after=5, vuln_class="idor",
                   run_agent=ra)
    assert ra.calls == 1                                     # cut after the first checkpoint
    assert ra.caps == [HUNT_EARLY_CUT_AFTER_TURNS_IMPACT]    # at the larger impact checkpoint
    assert out["data"]["kill_reason"] == "surface_unreached_early_cut"
