"""Tests for `agent/tui/aggregate.py` — the incremental fold."""
from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from amaterasu.agent.tui import aggregate as aggregate_mod
from amaterasu.agent.tui.aggregate import Aggregator, load_snapshot
from amaterasu.agent.tui.liveness import PHASE_THRESHOLDS


def _write(path: Path, events: list[dict]) -> None:
    path.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")


def _ev(etype, *, host=None, phase=None, ts="2026-10-23T10:00:00Z",
        detail=None, agent_id=None) -> dict:
    rec = {"type": etype, "host": host, "phase": phase, "ts": ts,
           "detail": detail or {}}
    if agent_id is not None:
        rec["agent_id"] = agent_id
    return rec


def _sample_events() -> list[dict]:
    """A small but representative mixed-type event stream, covering every
    handler family plus a couple of unmodelled types."""
    return [
        _ev("session_start", ts="2026-10-23T10:00:00Z"),
        _ev("agent_dispatch", host="api.example.com", phase="senior",
            ts="2026-10-23T10:00:01Z", detail={"agent_id": "senior:api.example.com:1"}),
        # A real per-lead dispatch (carries lead_key + a raw, unnormalized
        # alias vuln_class) -- seeds an open lead entry. Its own hunt_verdict
        # lands much later in this stream (see below), on the OTHER side of
        # the cold_fold/apply split index every parity test in this file
        # uses (events[:10] / events[10:]) -- this is what puts the new
        # dispatch-seeds-a-lead fold path under the same parity pressure
        # every other handler already gets (review fix round 2, Important #1).
        _ev("agent_dispatch", host="split.example.com", phase="hunt",
            ts="2026-10-23T10:00:01Z",
            detail={"vuln_class": "broken-access-control", "lead_key": "lead-split",
                    "agent_id": "hunt:split.example.com:1"}),
        _ev("llm_call_start", host="api.example.com", phase="hunt",
            ts="2026-10-23T10:00:02Z", detail={"call_id": "c1"}),
        _ev("llm_call", host="api.example.com", phase="hunt",
            ts="2026-10-23T10:00:05Z", agent_id="hunter:api.example.com:1",
            detail={"call_id": "c1", "cost_usd": 0.02, "input_tokens": 100,
                    "output_tokens": 50, "num_turns": 3}),
        _ev("llm_call_start", host="api.example.com", phase="hunt",
            ts="2026-10-23T10:00:06Z", detail={"call_id": "c2"}),
        _ev("llm_call_aborted", host="api.example.com", phase="hunt",
            ts="2026-10-23T10:00:07Z", detail={"call_id": "c2", "reason": "timeout",
                                                "tier": "primary"}),
        _ev("tool_run", host="api.example.com", phase="hunt",
            ts="2026-10-23T10:00:08Z", detail={"tool": "httpx", "duration_ms": 120}),
        _ev("tool_run", host="api.example.com", phase="hunt",
            ts="2026-10-23T10:00:09Z", detail={"tool": "httpx", "duration_ms": 80}),
        _ev("finding", host="api.example.com", phase="validate",
            ts="2026-10-23T10:00:10Z",
            detail={"vuln_class": "ssrf", "summary": "blind ssrf"}),
        _ev("pivot", host="api.example.com", phase="hunt",
            ts="2026-10-23T10:00:11Z", detail={"lead_key": "lead-1"}),
        _ev("hunt_verdict", host="api.example.com", phase="hunt",
            ts="2026-10-23T10:00:12Z", agent_id="hunter:api.example.com:1",
            detail={"lead_key": "lead-1", "outcome": "capped",
                    "cut_reason": "budget", "turns_used": 7}),
        _ev("pivot", host="api.example.com", phase="hunt",
            ts="2026-10-23T10:00:13Z", detail={"lead_key": "lead-2"}),
        _ev("hunt_verdict", host="split.example.com", phase="hunt",
            ts="2026-10-23T10:00:13Z", agent_id="hunt:split.example.com:1",
            detail={"lead_key": "lead-split", "outcome": "killed",
                    "cut_reason": "agent_killed", "turns_used": 2,
                    # Real `hunt_verdict` emit sites always normalize this
                    # (`orchestrator.py:2792`/`:2991`) -- matching that
                    # shape here, not the dispatch's raw alias.
                    "vuln_class": "auth-bypass"}),
        _ev("loop_detected", host="api.example.com", phase="hunt",
            ts="2026-10-23T10:00:14Z", detail={"kind": "hunt_analyst_osc"}),
        _ev("phase_change", ts="2026-10-23T10:00:15Z", detail={"new": "validate"}),
        _ev("budget_alloc", ts="2026-10-23T10:00:16Z",
            detail={"host": "api.example.com", "share": 10}),
        _ev("budget_reclaim", ts="2026-10-23T10:00:17Z", detail={"amount": 3}),
        _ev("host_abandoned", ts="2026-10-23T10:00:18Z",
            detail={"host": "dead.example.com", "reason": "no_signal"}),
        _ev("flow_record_stop", host="api.example.com",
            ts="2026-10-23T10:00:19Z", detail={"cost_usd": 0.01, "status": "stalled"}),
        _ev("battery_oracle", host="api.example.com",
            ts="2026-10-23T10:00:20Z", detail={"tier": "strong"}),
        _ev("subsystem", ts="2026-10-23T10:00:21Z",
            detail={"name": "battery_bridge", "confirmed": 2}),
        _ev("subsystem", ts="2026-10-23T10:00:22Z",
            detail={"name": "arsenal_health", "probed": 5, "degraded": 1}),
        _ev("tool_degraded", ts="2026-10-23T10:00:23Z",
            detail={"tool": "nuclei", "reason": "timeout"}),
        _ev("policy_deny", host="api.example.com",
            ts="2026-10-23T10:00:24Z", detail={"tool": "sqlmap", "category": "aggressive"}),
        _ev("human_needed", ts="2026-10-23T10:00:25Z",
            detail={"critical": True, "reason": "token_dead", "action": "relogin"}),
        _ev("lead_unreachable", host="api.example.com",
            ts="2026-10-23T10:00:26Z", detail={"lead_key": "lead-3"}),
        # Task 14: neither event type had a handler before this task (see
        # `aggregate.py`'s `HealthState.mcp_events` docstring) — both route
        # through the same `_h_mcp_event`.
        _ev("mcp_retry", ts="2026-10-23T10:00:26Z",
            detail={"server": "arsenal", "tool": "sqlmap", "attempt": 2,
                    "reason": "TimeoutError"}),
        _ev("mcp_pool_drain", ts="2026-10-23T10:00:27Z",
            detail={"server": "rag", "remaining": 1, "reason": "spawn failed"}),
        # Unmodelled type on purpose — Review Focus / hard requirement #5.
        _ev("some_future_event_type", host="api.example.com",
            ts="2026-10-23T10:00:27Z", detail={"whatever": True}),
        _ev("heartbeat", ts="2026-10-23T10:00:28Z"),
    ]


# -- core invariant -----------------------------------------------------------


def test_cold_fold_then_apply_equals_cold_fold_of_everything(tmp_path):
    events = _sample_events()
    full_path = tmp_path / "full" / "events.jsonl"
    full_path.parent.mkdir()
    _write(full_path, events)

    first_path = tmp_path / "first" / "events.jsonl"
    first_path.parent.mkdir()
    _write(first_path, events[:10])

    a = Aggregator()
    a.cold_fold(first_path)
    a.apply(events[10:])

    full_state = Aggregator().cold_fold(full_path)
    assert a.state == full_state


def test_apply_does_not_rescan_prior_events(tmp_path, monkeypatch):
    events = _sample_events()
    path = tmp_path / "events.jsonl"
    _write(path, events)

    a = Aggregator()
    a.cold_fold(path)

    calls = {"n": 0}
    import json as json_mod

    orig_loads = json_mod.loads

    def counting_loads(*args, **kwargs):
        calls["n"] += 1
        return orig_loads(*args, **kwargs)

    # `apply()` takes pre-parsed dicts — folding them must never touch the
    # JSON parser at all (that work was already done by the caller's
    # `EventSource.poll()`), which is what this patch proves.
    monkeypatch.setattr(json_mod, "loads", counting_loads)
    one_new = _ev("heartbeat", ts="2026-10-23T10:00:30Z")
    a.apply([one_new])
    assert calls["n"] == 0


def test_malformed_line_is_skipped_not_fatal(tmp_path):
    path = tmp_path / "events.jsonl"
    good1 = json.dumps(_ev("heartbeat", ts="2026-10-23T10:00:00Z"))
    good2 = json.dumps(_ev("heartbeat", ts="2026-10-23T10:00:01Z"))
    path.write_text(good1 + "\n" + "{not valid json truncated\n" + good2 + "\n",
                     encoding="utf-8")

    state = Aggregator().cold_fold(path)
    assert state.event_count == 2


def test_cold_fold_of_large_log_stays_under_budget(tmp_path):
    path = tmp_path / "events.jsonl"
    events = []
    hosts = [f"host{i}.example.com" for i in range(20)]
    for i in range(50_000):
        host = hosts[i % len(hosts)]
        events.append(_ev("tool_run", host=host, phase="hunt",
                          ts="2026-10-23T10:00:00Z",
                          detail={"tool": "httpx", "duration_ms": 10}))
    _write(path, events)

    t0 = time.monotonic()
    state = Aggregator().cold_fold(path)
    elapsed = time.monotonic() - t0
    assert state.event_count == 50_000
    assert elapsed < 2.0


def test_snapshot_roundtrip_and_staleness(tmp_path):
    targets_dir = tmp_path / "targets"
    apex_dir = targets_dir / "example.com"
    apex_dir.mkdir(parents=True)
    path = apex_dir / "events.jsonl"
    _write(path, _sample_events())

    a = Aggregator()
    a.cold_fold(path)
    a.save_snapshot()

    loaded = load_snapshot("example.com", targets_dir=targets_dir)
    assert loaded is not None
    assert loaded.state == a.state

    # Append an event -> file size/mtime change -> snapshot must be rejected.
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(_ev("heartbeat", ts="2026-10-23T10:00:31Z")) + "\n")

    assert load_snapshot("example.com", targets_dir=targets_dir) is None


def test_snapshot_missing_returns_none(tmp_path):
    targets_dir = tmp_path / "targets"
    (targets_dir / "example.com").mkdir(parents=True)
    (targets_dir / "example.com" / "events.jsonl").write_text("", encoding="utf-8")
    assert load_snapshot("example.com", targets_dir=targets_dir) is None


# -- entity liveness invariants (hard requirements carried from Task 4) -----


def test_no_event_agent_from_dispatch_marker_has_spawned_ts(tmp_path):
    path = tmp_path / "events.jsonl"
    _write(path, [
        _ev("agent_dispatch", host="api.example.com", phase="senior",
            ts="2026-10-23T10:00:01Z",
            detail={"agent_id": "senior:api.example.com:1"}),
    ])
    state = Aggregator().cold_fold(path)
    ent = state.agents["senior:api.example.com:1"]
    assert ent.last_event_ts is None
    assert ent.spawned_ts is not None


def test_dispatched_agent_keeps_original_spawned_ts_after_its_own_first_event():
    a = Aggregator()
    a.apply([
        _ev("agent_dispatch", host="api.example.com", phase="senior",
            ts="2026-10-23T10:00:01Z",
            detail={"agent_id": "senior:api.example.com:1"}),
        _ev("llm_call_start", host="api.example.com", phase="senior",
            ts="2026-10-23T10:00:05Z", agent_id="senior:api.example.com:1",
            detail={"call_id": "cX"}),
    ])
    ent = a.state.agents["senior:api.example.com:1"]
    # spawned at the dispatch marker, not re-stamped by the agent's own event.
    assert ent.spawned_ts == pytest.approx(1792749601.0)
    assert ent.last_event_ts == pytest.approx(1792749605.0)
    assert bool(ent.open_llm_call) is True  # non-empty set of open call_ids


def test_host_entity_always_has_spawned_ts():
    a = Aggregator()
    a.apply([_ev("tool_run", host="api.example.com", phase="hunt",
                 ts="2026-10-23T10:00:00Z", detail={"tool": "httpx"})])
    ent = a.state.hosts["api.example.com"]
    assert ent.spawned_ts is not None


def test_every_entity_phase_is_a_valid_threshold_key_even_when_event_phase_is_none():
    a = Aggregator()
    # No phase anywhere yet (global phase still "") -> must fall back to
    # config.PHASES[0], never None, or liveness.PHASE_THRESHOLDS[...] would
    # raise KeyError at render time.
    a.apply([_ev("tool_run", host="api.example.com", phase=None,
                 ts="2026-10-23T10:00:00Z", detail={"tool": "httpx"})])
    ent = a.state.hosts["api.example.com"]
    assert ent.phase is not None
    assert ent.phase in PHASE_THRESHOLDS  # does not raise KeyError


def test_unknown_event_type_still_bumps_event_count_and_refreshes_entity():
    a = Aggregator()
    a.apply([_ev("already_known_type_that_does_not_exist", host="api.example.com",
                 phase="hunt", ts="2026-10-23T10:00:00Z")])
    assert a.state.event_count == 1
    ent = a.state.hosts["api.example.com"]
    assert ent.last_event_ts is not None
    assert ent.last_event_type == "already_known_type_that_does_not_exist"


# -- cost/health shape spot-checks -------------------------------------------


def test_cost_state_matches_hand_fold_of_sample_stream(tmp_path):
    path = tmp_path / "events.jsonl"
    _write(path, _sample_events())
    state = Aggregator().cold_fold(path)
    cost = state.cost

    assert cost.llm_calls == 1  # only the successful llm_call, not the aborted one
    assert cost.cost_by_host["api.example.com"]["calls"] == 1
    assert cost.cost_by_host["api.example.com"]["cost_usd"] == pytest.approx(0.02)
    assert cost.tool_frequency["httpx"] == {"count": 2, "duration_ms": 200}
    assert len(cost.loop_incidents) == 1
    assert cost.phase_fanout == {"validate": 1}
    assert cost.budget["alloc"] == {"api.example.com": 10}
    assert cost.budget["reclaimed"] == 3
    assert cost.budget["abandoned"] == [{"host": "dead.example.com", "reason": "no_signal"}]
    assert cost.flows == {"recorded": 1, "cost_usd": pytest.approx(0.01), "stalled": 1}
    assert cost.battery == {"sent": 1, "strong": 1, "weak": 0, "confirmed_via_gate": 2}
    assert cost.capped_mid_investigation == ["lead-1"]
    # lead-2 was pivoted (closed) but never got a hunt_verdict -> without verdict.
    assert cost.leads_without_verdict == 1
    assert len(cost.top_calls) == 1


def test_health_state_matches_hand_fold_of_sample_stream(tmp_path):
    path = tmp_path / "events.jsonl"
    _write(path, _sample_events())
    state = Aggregator().cold_fold(path)
    health = state.health

    assert health.degraded_tools["nuclei"]["reason"] == "timeout"
    assert health.policy_denies[0]["tool"] == "sqlmap"
    assert health.policy_denies[0]["category"] == "aggressive"
    assert health.human_needed[0]["reason"] == "token_dead"
    assert health.lead_unreachable[0]["lead_key"] == "lead-3"
    assert health.arsenal_health == {"name": "arsenal_health", "probed": 5, "degraded": 1}
    assert len(health.loop_incidents) == 1
    assert [e["type"] for e in health.mcp_events] == ["mcp_retry", "mcp_pool_drain"]
    assert health.mcp_events[0]["server"] == "arsenal"
    assert health.mcp_events[1]["remaining"] == 1


def test_mcp_server_skipped_folds_into_health_mcp_events(tmp_path):
    """Regression for review finding 1 (Task 3 round 2): `mcp_server_skipped`
    (McpBridge._build dropping a whole server) had no `_HANDLERS` entry before
    this fix, so it silently fell on the floor instead of reaching
    `HealthState.mcp_events` -- fails red without the `_HANDLERS` registration."""
    path = tmp_path / "events.jsonl"
    _write(path, [
        {"id": "e1", "ts": "2026-01-01T00:00:00Z", "type": "mcp_server_skipped",
         "detail": {"server": "cve", "reason": "malformed-env"}},
    ])
    state = Aggregator().cold_fold(path)
    assert [e["type"] for e in state.health.mcp_events] == ["mcp_server_skipped"]
    assert state.health.mcp_events[0]["server"] == "cve"
    assert state.health.mcp_events[0]["reason"] == "malformed-env"


def test_findings_and_leads_are_populated():
    a = Aggregator()
    a.apply(_sample_events())
    assert a.state.findings[0]["vuln_class"] == "ssrf"
    leads_by_key = {l["lead_key"]: l for l in a.state.leads}
    assert leads_by_key["lead-1"]["outcome"] == "capped"
    assert leads_by_key["lead-1"]["turns_used"] == 7


def test_lead_enters_state_on_dispatch_before_any_verdict():
    """A lead must become visible the moment it is actually dispatched --
    not only once it is dead. `agent_dispatch`'s own `lead_key` (the real
    emit site: `orchestrator.py`'s per-lead dispatch, `detail={"vuln_class":
    ..., "lead_key": key, "agent_id": ...}`) is the real "a lead now
    exists" signal, well before any `hunt_verdict` lands -- this is what
    makes `views/leads.py`'s "em andamento" state reachable through a live
    run instead of only ever showing closed leads."""
    a = Aggregator()
    a.apply([
        _ev("agent_dispatch", host="live.example.com", phase="hunt",
            ts="2026-10-23T10:00:00Z",
            detail={"vuln_class": "idor", "lead_key": "lead-open",
                    "agent_id": "hunt:live.example.com:1"}),
    ])
    leads_by_key = {l["lead_key"]: l for l in a.state.leads}
    assert "lead-open" in leads_by_key
    assert leads_by_key["lead-open"]["outcome"] is None
    assert leads_by_key["lead-open"]["host"] == "live.example.com"
    assert leads_by_key["lead-open"]["vuln_class"] == "idor"


def test_lead_dispatch_entry_is_updated_not_duplicated_by_its_own_verdict():
    """The SAME lead_key's later `hunt_verdict` must update the dispatch-
    seeded entry in place, not add a second row for the same lead."""
    a = Aggregator()
    a.apply([
        _ev("agent_dispatch", host="live.example.com", phase="hunt",
            ts="2026-10-23T10:00:00Z",
            detail={"vuln_class": "idor", "lead_key": "lead-open",
                    "agent_id": "hunt:live.example.com:1"}),
        _ev("hunt_verdict", host="live.example.com", phase="hunt",
            ts="2026-10-23T10:00:05Z",
            detail={"lead_key": "lead-open", "outcome": "killed",
                    "cut_reason": "agent_killed", "turns_used": 4}),
    ])
    assert len(a.state.leads) == 1
    lead = a.state.leads[0]
    assert lead["lead_key"] == "lead-open"
    assert lead["outcome"] == "killed"
    assert lead["turns_used"] == 4


def test_lead_max_turns_from_dispatch_survives_the_verdict_replace():
    """I10: orchestrator.py now threads max_turns through agent_dispatch's
    own detail. No real hunt_verdict emit site carries max_turns itself,
    so _h_hunt_verdict's full-dict replace must fall back to whatever the
    dispatch entry already seeded, or this would silently vanish the
    instant the lead closes."""
    a = Aggregator()
    a.apply([
        _ev("agent_dispatch", host="live.example.com", phase="hunt",
            ts="2026-10-23T10:00:00Z",
            detail={"vuln_class": "idor", "lead_key": "lead-open",
                    "agent_id": "hunt:live.example.com:1", "max_turns": 15}),
    ])
    leads_by_key = {l["lead_key"]: l for l in a.state.leads}
    assert leads_by_key["lead-open"]["max_turns"] == 15

    a.apply([
        _ev("hunt_verdict", host="live.example.com", phase="hunt",
            ts="2026-10-23T10:00:05Z",
            detail={"lead_key": "lead-open", "outcome": "killed",
                    "cut_reason": "agent_killed", "turns_used": 4}),
    ])
    lead = a.state.leads[0]
    assert lead["turns_used"] == 4
    assert lead["max_turns"] == 15, "max_turns must survive the verdict replace"


def test_agent_dispatch_without_a_lead_key_never_seeds_a_lead():
    """A senior-consult (or any other) `agent_dispatch` with no `lead_key`
    in its detail -- the shape the existing sample fixture already uses --
    must not spuriously create a lead entry."""
    a = Aggregator()
    a.apply([
        _ev("agent_dispatch", host="api.example.com", phase="senior",
            ts="2026-10-23T10:00:01Z",
            detail={"agent_id": "senior:api.example.com:1"}),
    ])
    assert a.state.leads == []


def test_lead_dispatch_entry_normalizes_vuln_class_at_seed_time():
    """The dispatch emit site stores `vuln_class` raw (`orchestrator.py`'s
    wave-prepare loop, line ~3650), while BOTH real `hunt_verdict` emit
    sites store `normalize_vuln_class(...)` (lines ~2792, ~2991). Without
    normalizing at seed time too, the class column would visibly change
    the instant a lead closes -- review fix round 2, Important #2."""
    a = Aggregator()
    a.apply([
        _ev("agent_dispatch", host="live.example.com", phase="hunt",
            ts="2026-10-23T10:00:00Z",
            detail={"vuln_class": "broken-access-control", "lead_key": "lead-alias",
                    "agent_id": "hunt:live.example.com:1"}),
    ])
    leads_by_key = {l["lead_key"]: l for l in a.state.leads}
    assert leads_by_key["lead-alias"]["vuln_class"] == "auth-bypass"


def test_run_phase_tracks_last_seen_phase():
    a = Aggregator()
    a.apply(_sample_events())
    assert a.state.phase == "hunt"  # last non-null `phase` field in the stream


# -- fix round 1 -----------------------------------------------------------


def _apex_dir(tmp_path, name="example.com"):
    targets = tmp_path / "targets"
    d = targets / name
    d.mkdir(parents=True)
    return targets, d / "events.jsonl"


def test_snapshot_resume_then_apply_equals_single_pass_fold(tmp_path):
    events = _sample_events()
    targets, path = _apex_dir(tmp_path)
    _write(path, events[:10])
    a = Aggregator()
    a.cold_fold(path)
    a.save_snapshot()

    resumed = load_snapshot("example.com", targets_dir=targets)
    assert resumed is not None
    resumed.apply(events[10:])

    whole = tmp_path / "whole.jsonl"
    _write(whole, events)
    expected = Aggregator().cold_fold(whole)
    assert resumed.state == expected
    # the specific fields the accumulators back. "lead-split" is seeded by
    # its dispatch (first half, cold_fold) and closed by its verdict
    # (second half, apply) -- straddling the exact split point this test
    # exists to pressure-test, so its presence here (correctly updated in
    # place, not duplicated) IS part of what this test now proves.
    assert [l["lead_key"] for l in resumed.state.leads] == ["lead-split", "lead-1"]
    split_lead = resumed.state.leads[0]
    assert split_lead["outcome"] == "killed"  # the verdict landed, not left "open"
    # The verdict's own (already-normalized) vuln_class replaced the seed's
    # raw alias wholesale -- this proves the UPDATE-not-duplicate half of
    # the fold, not seed-time normalization itself (that is
    # test_lead_dispatch_entry_normalizes_vuln_class_at_seed_time, which
    # uses a dispatch with no verdict so nothing can overwrite it).
    assert split_lead["vuln_class"] == "auth-bypass"
    assert resumed.state.cost.leads_without_verdict == 1
    assert len(resumed.state.cost.top_calls) == 1


def test_two_overlapping_calls_on_the_same_host_dont_clobber_each_other():
    """I1: with HUNT_WAVE_WIDTH>1, two leads on the SAME host can have
    concurrent llm_call_start events open at once. Closing call B must
    NOT clear call A's still-open flag -- the exact bug a bare bool had."""
    a = Aggregator()
    a.apply([
        _ev("llm_call_start", host="api.example.com", phase="hunt",
            detail={"call_id": "call-A"}),
        _ev("llm_call_start", host="api.example.com", phase="hunt",
            detail={"call_id": "call-B"}),
    ])
    host = a.state.hosts["api.example.com"]
    assert host.open_llm_call == {"call-A", "call-B"}

    a.apply([
        _ev("llm_call", host="api.example.com", phase="hunt",
            detail={"call_id": "call-B"}),
    ])
    assert host.open_llm_call == {"call-A"}, \
        "closing call-B must not clear call-A's still-open flag"

    a.apply([
        _ev("llm_call_aborted", host="api.example.com", phase="hunt",
            detail={"call_id": "call-A", "reason": "x", "tier": "y"}),
    ])
    assert host.open_llm_call == set()


def test_snapshot_resume_keeps_open_llm_call_pairing(tmp_path):
    targets, path = _apex_dir(tmp_path)
    start = _ev("llm_call_start", host="h.example.com", phase="hunt",
                ts="2026-10-23T10:00:00Z", detail={"call_id": "c9"})
    end = _ev("llm_call", host="h.example.com", phase="hunt",
              ts="2026-10-23T10:00:03Z", detail={"call_id": "c9", "cost_usd": 0.1})
    _write(path, [start])
    a = Aggregator()
    a.cold_fold(path)
    a.save_snapshot()
    resumed = load_snapshot("example.com", targets_dir=targets)
    assert bool(resumed.state.hosts["h.example.com"].open_llm_call) is True
    resumed.apply([end])
    assert bool(resumed.state.hosts["h.example.com"].open_llm_call) is False


def test_snapshot_rejected_for_same_size_different_content(tmp_path):
    targets, path = _apex_dir(tmp_path)
    _write(path, [_ev("heartbeat", ts="2026-10-23T10:00:00Z"),
                  _ev("tool_run", host="aaaa.example.com", ts="2026-10-23T10:00:01Z")])
    a = Aggregator()
    a.cold_fold(path)
    a.save_snapshot()
    st = path.stat()
    raw = path.read_bytes()
    path.write_bytes(raw.replace(b"aaaa", b"bbbb"))
    import os
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))  # identical size AND mtime
    assert path.stat().st_size == st.st_size
    assert load_snapshot("example.com", targets_dir=targets) is None


def test_snapshot_rejected_for_append_within_same_mtime(tmp_path):
    targets, path = _apex_dir(tmp_path)
    _write(path, [_ev("heartbeat", ts="2026-10-23T10:00:00Z")])
    a = Aggregator()
    a.cold_fold(path)
    a.save_snapshot()
    st = path.stat()
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(_ev("heartbeat", ts="2026-10-23T10:00:01Z")) + "\n")
    import os
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert load_snapshot("example.com", targets_dir=targets) is None


def test_save_snapshot_after_apply_is_refused(tmp_path):
    _, path = _apex_dir(tmp_path)
    _write(path, [_ev("heartbeat")])
    a = Aggregator()
    a.cold_fold(path)
    a.apply([_ev("heartbeat")])
    with pytest.raises(RuntimeError):
        a.save_snapshot()


def test_malformed_ts_on_host_first_event_falls_back_to_last_good_ts():
    a = Aggregator()
    a.apply([
        _ev("heartbeat", ts="2026-10-23T10:00:00Z"),
        _ev("tool_run", host="new.example.com", phase="hunt", ts="garbage",
            detail={"tool": "httpx"}),
    ])
    ent = a.state.hosts["new.example.com"]
    assert ent.spawned_ts == pytest.approx(1792749600.0)
    assert ent.last_event_ts == pytest.approx(1792749600.0)


def test_malformed_ts_on_dispatch_marker_falls_back_to_last_good_ts():
    a = Aggregator()
    a.apply([
        _ev("heartbeat", ts="2026-10-23T10:00:00Z"),
        _ev("agent_dispatch", host="h.example.com", phase="senior", ts=None,
            detail={"agent_id": "senior:h.example.com:1"}),
    ])
    ent = a.state.agents["senior:h.example.com:1"]
    assert ent.spawned_ts == pytest.approx(1792749600.0)
    assert ent.last_event_ts is None


def test_idle_apply_does_not_resort_history(monkeypatch):
    a = Aggregator()
    a.apply([_ev("llm_call", host="h", phase="hunt", ts="2026-10-23T10:00:00Z",
                 detail={"cost_usd": i / 100}) for i in range(500)])
    sorts = {"n": 0}
    real_sorted = sorted

    def counting_sorted(*args, **kwargs):
        sorts["n"] += 1
        return real_sorted(*args, **kwargs)

    # module-level name shadows the builtin for aggregate.py's own lookups
    monkeypatch.setattr(aggregate_mod, "sorted", counting_sorted, raising=False)
    for _ in range(100):
        a.apply([])
    a.apply([_ev("heartbeat")])  # an event that invalidates nothing
    assert sorts["n"] == 0
    a.apply([_ev("llm_call", host="h", phase="hunt", detail={"cost_usd": 9.0})])
    assert sorts["n"] == 1
    assert a.state.cost.top_calls[0]["detail"]["cost_usd"] == 9.0


def test_session_end_is_known_end_evidence_until_a_later_session_start():
    from amaterasu.agent.tui.aggregate import Aggregator
    agg = Aggregator()
    agg.apply([{"type": "session_start", "ts": "2026-01-01T00:00:00Z"}])
    assert agg.state.session_ended is False
    agg.apply([{"type": "session_end", "ts": "2026-01-01T00:10:00Z",
                "detail": {"reason": "done"}}])
    assert agg.state.session_ended is True
    assert agg.state.session_end_reason == "done"
    agg.apply([{"type": "session_start", "ts": "2026-01-01T01:00:00Z"}])  # resumed
    assert agg.state.session_ended is False
