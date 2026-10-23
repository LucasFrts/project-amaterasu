"""Tests for `agent/tui/liveness.py` — computed status.

No clock reads: every test picks its own `now` and passes it explicitly.
"""
from __future__ import annotations

from amaterasu.agent import config
from amaterasu.agent.tui.liveness import (
    GLYPHS,
    LLM_CALL_CEILING_S,
    MCP_RETRY_CEILING_S,
    PHASE_THRESHOLDS,
    STARTING_CEILING_S,
    EntityState,
    compute_status,
)

now = 1_000_000.0


def state(
    *,
    phase="hunt",
    last_event_ts=now,
    has_verdict=False,
    open_llm_call=False,
    open_mcp_retry=False,
    spawned_ts=now,
    kind="agent",
    id="hunter:example.com:1",
    last_event_type="tool_run",
):
    return EntityState(
        kind=kind,
        id=id,
        phase=phase,
        last_event_ts=last_event_ts,
        last_event_type=last_event_type,
        has_verdict=has_verdict,
        open_llm_call=open_llm_call,
        open_mcp_retry=open_mcp_retry,
        spawned_ts=spawned_ts,
    )


def test_recent_event_is_active():
    assert compute_status(state(phase="hunt", last_event_ts=now - 10), now)[0] == "active"


def test_silent_past_phase_threshold_without_verdict_is_stalled():
    s, ctx = compute_status(state(phase="hunt", last_event_ts=now - 900, has_verdict=False), now)
    assert s == "stalled"
    assert "15m" in ctx


def test_silent_past_threshold_with_verdict_is_inactive_not_stalled():
    # the distinction that solves the operator's problem
    s, _ = compute_status(state(phase="hunt", last_event_ts=now - 900, has_verdict=True), now)
    assert s == "inactive"


def test_open_llm_call_is_thinking_not_stalled():
    s, _ = compute_status(state(phase="hunt", last_event_ts=now - 900, open_llm_call=True), now)
    assert s == "thinking"


def test_open_mcp_retry_is_not_stalled():
    # Amended from the plan's verbatim 900s fixture (copy-paste from the
    # sibling llm_call test, not a considered value): the test's actual
    # intent is "an open retry suppresses a stall", not "...forever". 900s
    # is past MCP_RETRY_CEILING_S (120s) by construction, so it would wrongly
    # fail once the ceiling is enforced. Using an elapsed value under the
    # ceiling still pins exactly what this test meant to pin — see
    # test_open_mcp_retry_past_ceiling_falls_through_to_stalled for the
    # ceiling's own coverage.
    assert compute_status(state(phase="hunt", last_event_ts=now - 60, open_mcp_retry=True), now)[0] != "stalled"


def test_open_mcp_retry_on_short_threshold_phase_is_active_not_stalled():
    # The ceiling branch only ever changes the answer on a short-threshold
    # phase: "fingerprint" (60s) at elapsed 100s would read "stalled" via
    # plain fallthrough, but is still inside MCP_RETRY_CEILING_S (120s), so
    # the open-retry branch must fire and read "active". (The sibling test
    # below uses phase="hunt", whose 240s threshold is >= the 120s ceiling —
    # that case can never distinguish the branch from the plain fallthrough.)
    assert MCP_RETRY_CEILING_S > PHASE_THRESHOLDS["fingerprint"]
    s, _ = compute_status(
        state(phase="fingerprint", last_event_ts=now - 100, open_mcp_retry=True, has_verdict=False),
        now,
    )
    assert s == "active"


def test_open_mcp_retry_past_ceiling_falls_through_to_stalled():
    # Defense in depth, same shape as the llm_call ceiling test: a retry
    # flag still open past MCP_RETRY_CEILING_S means the watchdog that was
    # supposed to resolve it has itself failed — the honest reading is
    # "stalled", not a reassuring "busy" spinner forever.
    # Past the ceiling, the retry flag no longer suppresses anything — the
    # entity is judged by the ordinary phase-threshold logic. "hunt"'s own
    # threshold is 240s, so elapsed must clear BOTH the ceiling and the
    # phase threshold to read as stalled here.
    stale = now - (max(MCP_RETRY_CEILING_S, PHASE_THRESHOLDS["hunt"]) + 1)
    s, _ = compute_status(
        state(phase="hunt", last_event_ts=stale, open_mcp_retry=True, has_verdict=False), now
    )
    assert s == "stalled"


def test_spawned_with_no_own_event_is_starting():
    assert compute_status(state(last_event_ts=None, spawned_ts=now - 5), now)[0] == "starting"


def test_starting_well_past_ceiling_is_stalled():
    # Defense in depth, same shape as the llm_call/mcp_retry ceilings: a
    # dispatched entity that has produced NOT ONE event past
    # STARTING_CEILING_S is a stronger stall signal than one that merely
    # went quiet mid-phase, so it reads "stalled" rather than "starting"
    # forever. Picks an elapsed value well clear of both STARTING_CEILING_S
    # and hunt's own threshold so it cannot be mistaken for exercising the
    # (now removed) threshold hop — see
    # test_no_event_hunt_entity_past_starting_ceiling_is_stalled_not_active
    # for the test that actually pins "no hop".
    stale_spawn = now - (max(STARTING_CEILING_S, PHASE_THRESHOLDS["hunt"]) + 1)
    s, _ = compute_status(
        state(phase="hunt", last_event_ts=None, spawned_ts=stale_spawn, has_verdict=False), now
    )
    assert s == "stalled"


def test_no_event_hunt_entity_past_starting_ceiling_is_stalled_not_active():
    # The phase threshold measures silence since a last event; a no-event
    # entity has no such clock. At 100s past spawn (> STARTING_CEILING_S,
    # < hunt's 240s threshold) it must already read stalled.
    assert STARTING_CEILING_S < 100 < PHASE_THRESHOLDS["hunt"]
    s, ctx = compute_status(state(phase="hunt", last_event_ts=None, spawned_ts=now - 100), now)
    assert s == "stalled"
    assert ctx != ""


def test_no_event_entity_at_ceiling_boundary_is_still_starting():
    assert compute_status(state(last_event_ts=None, spawned_ts=now - STARTING_CEILING_S), now)[0] == "starting"


def test_no_event_and_no_spawned_ts_is_stalled_not_starting():
    # Zero evidence of life: no optimistic label.
    s, _ = compute_status(state(last_event_ts=None, spawned_ts=None), now)
    assert s == "stalled"


def test_thresholds_are_per_phase_not_global():
    old = now - 150
    assert compute_status(state(phase="recon", last_event_ts=old), now)[0] == "active"
    assert compute_status(state(phase="fingerprint", last_event_ts=old), now)[0] == "stalled"


def test_every_phase_has_a_threshold():
    # Keyed off config.PHASES on purpose: a phase added there with no
    # matching entry here must fail loudly, not silently default.
    for phase in config.PHASES:
        assert phase in PHASE_THRESHOLDS, f"missing threshold for phase {phase!r}"


def test_open_llm_call_past_ceiling_falls_through_to_normal_logic():
    # Defense in depth: an open call older than LLM_CALL_CEILING_S must stop
    # reading as "thinking" and fall through to the ordinary threshold
    # check, which here means "stalled" (well past the hunt threshold, no
    # verdict).
    stale = now - (LLM_CALL_CEILING_S + 1)
    s, _ = compute_status(
        state(phase="hunt", last_event_ts=stale, open_llm_call=True, has_verdict=False), now
    )
    assert s == "stalled"


def test_open_llm_call_past_ceiling_with_verdict_is_inactive():
    stale = now - (LLM_CALL_CEILING_S + 1)
    s, _ = compute_status(
        state(phase="hunt", last_event_ts=stale, open_llm_call=True, has_verdict=True), now
    )
    assert s == "inactive"


def test_thinking_context_string():
    _, ctx = compute_status(state(phase="hunt", last_event_ts=now - 5, open_llm_call=True), now)
    assert ctx == "pensando"


def test_active_context_string_is_empty():
    _, ctx = compute_status(state(phase="hunt", last_event_ts=now - 5), now)
    assert ctx == ""


def test_glyphs_cover_every_status():
    for status in ("active", "thinking", "starting", "stalled", "inactive"):
        assert status in GLYPHS
