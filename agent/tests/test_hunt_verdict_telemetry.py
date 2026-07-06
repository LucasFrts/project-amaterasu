import json
from pathlib import Path
from amaterasu.agent.telemetry import EventLog


def test_every_closed_lead_has_one_hunt_verdict(tmp_path):
    # Simulate the orchestrator's emit calls for one lead that dies at the cap.
    elog = EventLog(tmp_path)
    lead_key = "https://h/|q|xss"
    elog.emit("hypothesis", host="h", phase="hunt",
              detail={"vuln_class": "xss", "reason": "no_probe", "lead_key": lead_key})
    elog.emit("pivot", host="h", phase="hunt",
              detail={"found": 0, "accepted": 0, "depth": 1, "lead_key": lead_key})
    elog.emit("hunt_verdict", host="h", phase="hunt",
              detail={"outcome": "capped", "reason": "turn_cap", "cut_reason": "budget_exhausted",
                      "turns_used": 26, "lead_key": lead_key, "vuln_class": "xss"})

    events = [json.loads(l) for l in (tmp_path / "events.jsonl").read_text().splitlines()]
    verdicts = [e for e in events if e["type"] == "hunt_verdict"]
    assert len(verdicts) == 1
    assert verdicts[0]["detail"]["lead_key"] == lead_key
    # every hunt event for this lead carries the lead_key for chain reconstruction
    for e in events:
        if e["type"] in ("hypothesis", "pivot", "hunt_verdict"):
            assert e["detail"]["lead_key"] == lead_key


def test_baseline_tiktok_fixture_all_capped(tmp_path):
    """Guard: on the pre-reform behavior, leads that produced no candidate must
    classify as 'capped', never silently vanish. Locks the RC1/RC2 baseline."""
    from amaterasu.agent.orchestrator import _lead_outcome
    # no candidate, stalled -> capped/no_progress (today's silent found=0)
    assert _lead_outcome({}, False, cands_after=0, cands_before=0, no_progress=5) \
        == ("capped", "no_progress")
    # explicit continue survives
    assert _lead_outcome({"status": "continue"}, True, cands_after=0,
                         cands_before=0, no_progress=0) == ("continue", "agent_continue")
