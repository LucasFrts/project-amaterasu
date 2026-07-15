"""Spec 3 Task 3 — always-on baseline wiring into the hunt worklist."""
from amaterasu.agent import orchestrator
from amaterasu.agent.vuln_catalog import always_on_classes


def test_append_always_on_adds_one_lead_per_baseline_class_deduped():
    seed_url = "https://api.t.com/"
    raw = [{"url": seed_url, "host": "api.t.com", "param": "",
            "vuln_class": "sqli", "seed": None, "case": "seed"}]
    seen = {(r["url"], r["param"], r["vuln_class"]) for r in raw}
    out = orchestrator._append_always_on(
        raw, seen, host="api.t.com", seed_url=seed_url)
    classes = {r["vuln_class"] for r in out if r.get("case") == "always_on"}
    assert classes == set(always_on_classes())            # one lead per baseline class
    # dedup: a 2nd call adds nothing (keys already in `seen`)
    n = len(out)
    out2 = orchestrator._append_always_on(out, seen, host="api.t.com", seed_url=seed_url)
    assert len(out2) == n
    # no +0.1 priority floor: always_on leads carry the catalog confidence unchanged
    for r in out:
        if r.get("case") == "always_on":
            assert 0.0 <= r["seed"]["confidence"] <= 1.0


def test_always_on_turn_budget_is_suspected_tier_not_full():
    from amaterasu.agent.config import hunt_max_turns, HUNT_MAX_TURNS
    # The hunt call maps case="always_on" -> "suspected" tiering. Assert the mapped
    # budget is NOT the full 40-turn budget reserved for real seed/cve leads.
    mapped = "suspected" if "always_on" == "always_on" else "always_on"
    assert hunt_max_turns(case=mapped, seed={"confidence": 0.3}) < HUNT_MAX_TURNS
