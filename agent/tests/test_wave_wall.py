"""A hunt wave runs distinct-class leads concurrently and merges by input order.
Each hunt is now bounded at every primitive (API DS_API_TIMEOUT, MCP _read_line,
subprocess), and run_loop enforces a per-hunt wall between turns — but run_wave's
`f.result()` had NO timeout, so one worker that overran (or a leaked thread from a
bounded-but-slow op) made the whole wave wait on it. run_wave takes a wall budget:
the TOTAL wave wait is capped; a lead that overruns the deadline yields None (skipped,
like any failed lead) and the wave returns so the hunt loop keeps moving.
"""
import time

from amaterasu.agent.wave import run_wave


def test_wave_wall_skips_an_overrunning_lead_and_returns():
    def hunt_one(lead):
        if lead == "slow":
            time.sleep(3)                  # > wall(1.0): overruns, but a killed worker
            return "should-not-appear"
        return f"done:{lead}"

    leads = ["a", "slow", "b"]
    t0 = time.monotonic()
    out = run_wave(leads, hunt_one, width=3, wall=1.0)
    elapsed = time.monotonic() - t0

    assert elapsed < 5, f"wave did not honor the wall: {elapsed:.1f}s"
    by_lead = dict(out)
    assert by_lead["a"] == "done:a"
    assert by_lead["b"] == "done:b"
    assert by_lead["slow"] is None         # overran the wall -> skipped
    # order + completeness preserved
    assert [lead for lead, _ in out] == leads


def test_wave_no_wall_still_completes_fast_leads():
    out = run_wave(["a", "b"], lambda l: f"done:{l}", width=2, wall=5.0)
    assert dict(out) == {"a": "done:a", "b": "done:b"}
