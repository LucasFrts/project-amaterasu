"""FIX 6 outcome tagging: an early-cut lead closes as outcome "capped" with the distinct
cut_reason "surface_unreached_early_cut" (the hunt_verdict event's outcome/cut_reason are
both taken from _lead_outcome's tuple)."""
from amaterasu.agent.hunt_runner import run_hunt
from amaterasu.agent.orchestrator import _lead_outcome


class _Recorder:
    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = 0
    def __call__(self, role, body, in_scope, **kw):
        self.calls += 1
        return {"role": role, "raw": "", "data": self.replies.pop(0)}


def test_early_cut_lead_closes_capped_with_distinct_cut_reason():
    ra = _Recorder([{"status": "continue", "carry_forward": "guessed a route"}])
    res = run_hunt(lambda c: "body", ["h"], provider=None, model="m", max_turns=11,
                   lap_turns=10, compaction=True, early_cut_after=5, run_agent=ra)
    outcome, cut = _lead_outcome(res["data"], False, cands_after=0, cands_before=0,
                                 no_progress=False, had_reply=True, surface_reached=False)
    assert (outcome, cut) == ("capped", "surface_unreached_early_cut")
    # a full-budget miss (no early cut) keeps its old classification
    outcome2, cut2 = _lead_outcome({}, False, cands_after=0, cands_before=0,
                                   no_progress=False, had_reply=True)
    assert (outcome2, cut2) == ("capped", "no_candidate")
