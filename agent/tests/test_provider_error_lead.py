"""A live run hit four DeepSeek transport failures ("Request timed out",
"Connection error", then 402 Insufficient Balance). Each one returned an empty
completion, and the hunt loop scored the lead `no_progress` — an infrastructure
failure recorded as a hunt result. The leads (/erasure-request, /rest/chat,
/api/upload — real Juice Shop surface) were marked tested and never revisited.

A hunt that produced NO reply at all is not evidence about the lead."""
from __future__ import annotations

from amaterasu.agent.orchestrator import _lead_outcome, _requeue_on_provider_error


def test_empty_reply_is_a_provider_error_not_a_hunt_result():
    out, cut = _lead_outcome({}, False, cands_after=0, cands_before=0,
                             no_progress=1, had_reply=False)
    assert (out, cut) == ("capped", "provider_error")


def test_a_real_but_empty_handed_hunt_is_still_no_progress():
    # The agent replied and found nothing — that IS evidence, and the spin guard
    # must keep seeing it.
    out, cut = _lead_outcome({}, False, cands_after=0, cands_before=0,
                             no_progress=1, had_reply=True)
    assert (out, cut) == ("capped", "no_progress")


def test_a_promoted_candidate_wins_over_every_other_signal():
    # Family 2 / Task 2.1 (SP-D): promotion now also requires surface_reached
    # evidence (a candidate-count delta alone is a "hollow promotion" — see
    # test_lead_outcome_does_not_promote_without_surface_reached). With that
    # evidence present, the promoted-candidate branch still wins over every
    # other signal (no_progress spin count, no reply at all), which is what
    # this test guards.
    out, cut = _lead_outcome({}, True, cands_after=1, cands_before=0,
                             no_progress=3, had_reply=False, surface_reached=True)
    assert (out, cut) == ("confirmed", "candidate_promoted")


def test_provider_error_requeues_the_lead_once():
    seen: dict = {}
    assert _requeue_on_provider_error("k1", seen) is True     # first failure: retry
    assert _requeue_on_provider_error("k1", seen) is False    # second: give up
    assert _requeue_on_provider_error("k2", seen) is True     # tracked per lead


def test_non_provider_outcomes_never_requeue():
    seen: dict = {}
    assert _requeue_on_provider_error("k1", seen, outcome="no_candidate") is False
    assert _requeue_on_provider_error("k1", seen, outcome="killed_by_agent") is False
    assert seen == {}
