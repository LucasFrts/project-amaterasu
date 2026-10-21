"""Tests for agent/explore_bot.py — explore_host(), the active-exploration
mini-bot built on perceive_think_act.run_loop (Task 5/6). All tests inject a
fake run_loop and fake Subdomain-like `sd` object; nothing here touches a
real browser backend, provider, or state.json."""
from __future__ import annotations

from amaterasu.agent.explore_bot import explore_host
from amaterasu.agent.perceive_think_act import Decision, LoopResult


class _FakeSubdomain:
    def __init__(self):
        self.surface_calls: list[list[dict]] = []
        self.suspected_calls: list[list[dict]] = []
        self.state: dict = {}

    def add_surface(self, items):
        self.surface_calls.append(list(items))

    def set_suspected(self, items):
        self.suspected_calls.append(list(items))


class _FakeScopeGate:
    def allows(self, url):
        return True


class _FakeProvider:
    pass


def _step(action, target=None, acted=True, blocked_reason=None):
    decision = Decision(action=action, target=target, value=None,
                        rationale="r", confidence=0.5, new_knowledge=[])
    return {
        "capture_summary": target or "",
        "decision": decision,
        "acted": acted,
        "blocked_reason": blocked_reason,
    }


def test_explore_host_wanders_before_first_write_action():
    calls = []

    def fake_run_loop(host, goal, **kwargs):
        calls.append(goal)
        return LoopResult(status="completed", steps=[], knowledge=[],
                           cost_usd=0.0, why="model decided to stop")

    explore_host("x.test", scope_gate=_FakeScopeGate(), provider=_FakeProvider(),
                  sd=_FakeSubdomain(), run_loop_fn=fake_run_loop)

    assert len(calls) == 1
    goal = calls[0].lower()
    assert "browse" in goal or "visit other screens" in goal or "wander" in goal


def test_explore_host_stops_after_flow_cap_reached():
    calls = []

    def fake_run_loop(host, goal, **kwargs):
        calls.append(goal)
        return LoopResult(status="completed", steps=[], knowledge=[],
                           cost_usd=0.0, why="model decided to stop")

    result = explore_host("x.test", scope_gate=_FakeScopeGate(),
                          provider=_FakeProvider(), sd=_FakeSubdomain(),
                          run_loop_fn=fake_run_loop, flow_cap=1)

    assert len(calls) == 1
    assert result["status"] == "completed"


def test_explore_host_writes_discovered_surface_with_discovered_via_tag():
    steps = [
        _step("navigate", target="https://x.test/new-page", acted=True),
    ]

    def fake_run_loop(host, goal, **kwargs):
        return LoopResult(status="completed", steps=steps, knowledge=[],
                           cost_usd=0.0, why="model decided to stop")

    sd = _FakeSubdomain()
    result = explore_host("x.test", scope_gate=_FakeScopeGate(),
                          provider=_FakeProvider(), sd=sd,
                          run_loop_fn=fake_run_loop)

    assert sd.surface_calls, "add_surface was never called"
    written = sd.surface_calls[0]
    assert len(written) == 1
    assert written[0]["discovered_via"] == "active_exploration"
    assert written[0]["url"] == "https://x.test/new-page"
    assert result["surface_added"] == 1


def test_explore_host_writes_hypothesis_to_suspected():
    steps = []
    knowledge = [
        "price field editable post-creation with no observed bounds check",
    ]

    def fake_run_loop(host, goal, **kwargs):
        return LoopResult(status="completed", steps=steps, knowledge=knowledge,
                           cost_usd=0.0, why="model decided to stop")

    sd = _FakeSubdomain()
    result = explore_host("x.test", scope_gate=_FakeScopeGate(),
                          provider=_FakeProvider(), sd=sd,
                          run_loop_fn=fake_run_loop)

    assert sd.suspected_calls, "set_suspected was never called"
    written = sd.suspected_calls[-1]
    assert len(written) == 1
    entry = written[0]
    assert entry["vuln_class"]
    assert entry["signal"] == knowledge[0]
    assert entry["confidence"] <= 0.3
    assert "evidence" in entry
    assert result["suspected_added"] == 1


def test_explore_host_merges_new_suspected_with_existing_triage_entries():
    """set_suspected is a full REPLACE of state['suspected'] (blackboard.py), not
    a merge. explore_host must read-merge-dedup so it never clobbers triage's
    suspected signal for this host (Finding 1 of the final whole-branch review)."""
    existing_entry = {"vuln_class": "sqli", "signal": "triage-derived signal",
                       "confidence": 0.6}
    sd = _FakeSubdomain()
    sd.state["suspected"] = [existing_entry]

    knowledge = [
        "price field editable post-creation with no observed bounds check",
    ]

    def fake_run_loop(host, goal, **kwargs):
        return LoopResult(status="completed", steps=[], knowledge=knowledge,
                           cost_usd=0.0, why="model decided to stop")

    explore_host("x.test", scope_gate=_FakeScopeGate(), provider=_FakeProvider(),
                  sd=sd, run_loop_fn=fake_run_loop)

    assert sd.suspected_calls, "set_suspected was never called"
    written = sd.suspected_calls[-1]
    assert existing_entry in written, (
        "triage's pre-existing suspected entry was clobbered")
    assert any(e.get("signal") == knowledge[0] for e in written), (
        "the bot's own new hypothesis is missing from the merged list")
    assert len(written) == 2


def test_explore_host_degrades_cleanly_on_run_loop_error():
    def fake_run_loop(host, goal, **kwargs):
        return LoopResult(status="error", steps=[], knowledge=[],
                           cost_usd=0.0, why="backend open failed: boom")

    result = explore_host("x.test", scope_gate=_FakeScopeGate(),
                          provider=_FakeProvider(), sd=_FakeSubdomain(),
                          run_loop_fn=fake_run_loop)

    assert result["status"] == "error"
    assert result["surface_added"] == 0
    assert result["suspected_added"] == 0
    assert "why" in result
