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
    RUN_ENDED_SILENCE_S,
    STARTING_CEILING_S,
    EntityState,
    compute_status,
    format_duration,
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


def test_no_stale_or_extra_threshold_keys():
    # Reverse direction of the check above: a key in PHASE_THRESHOLDS that
    # is not a canonical phase is either stale (the phase was renamed/removed
    # from config.PHASES) or a non-canonical pseudo-phase token that should
    # go through DEFAULT_THRESHOLD instead of earning its own entry.
    extra = set(PHASE_THRESHOLDS) - set(config.PHASES)
    assert extra == set(), f"PHASE_THRESHOLDS has non-canonical keys: {extra}"


def test_unknown_phase_token_falls_through_to_default_threshold_not_keyerror():
    # C1: a non-canonical phase (e.g. "senior", stamped by `_run_consult`
    # for the duration of a senior consult) must not raise KeyError and
    # poison the entity's status for the rest of the run.
    s, _ = compute_status(
        state(phase="senior", last_event_ts=now - 10, has_verdict=False), now
    )
    assert s == "active"


def test_phase_none_falls_through_to_default_threshold_not_keyerror():
    # The dataclass signature permits phase=None; the lookup must stay
    # total even for that case.
    s, _ = compute_status(
        state(phase=None, last_event_ts=now - 10, has_verdict=False), now
    )
    assert s == "active"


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


# --- run_ended: a finished run reads "inactive"/"encerrado", never
# "stalled"/"parado" — the fix for the roster/status-bar contradicting the
# Chrome banner (2026-10-23 follow-up round). -----------------------------

def test_run_ended_silent_past_threshold_reads_inactive_not_stalled():
    stale = now - (RUN_ENDED_SILENCE_S + 1)
    s, ctx = compute_status(state(phase="hunt", last_event_ts=stale), now, run_ended=True)
    assert s == "inactive"
    assert "encerrado" in ctx
    assert "parado" not in ctx


def test_run_ended_false_keeps_the_ordinary_stalled_reading():
    # Same elapsed silence, run_ended=False (the default): a genuinely
    # mid-run stuck agent must still read "stalled" -- this is the
    # regression the fix must NOT cause (the real G1 case this module
    # exists for in the first place).
    stale = now - (RUN_ENDED_SILENCE_S + 1)
    s, ctx = compute_status(state(phase="hunt", last_event_ts=stale), now)
    assert s == "stalled"
    assert "parado" in ctx


def test_run_ended_short_real_stall_is_unaffected():
    # The G1 scenario this module was built for: 840s (14min) of silence
    # mid-"hunt" is a real, present-tense stall -- nowhere near
    # RUN_ENDED_SILENCE_S (1h). run_ended=True must not retroactively
    # relabel it either, because `app.py::_run_ended` would never compute
    # True for an entity this recent in the first place; this pins that
    # `compute_status` itself does not get overzealous if ever called with
    # a mismatched `run_ended` by mistake would still be a real stall.
    s, _ = compute_status(state(phase="hunt", last_event_ts=now - 840), now)
    assert s == "stalled"


def test_run_ended_past_starting_ceiling_reads_inactive():
    s, ctx = compute_status(
        state(last_event_ts=None, spawned_ts=now - (RUN_ENDED_SILENCE_S + 1)),
        now, run_ended=True,
    )
    assert s == "inactive"
    assert "encerrado" in ctx


def test_run_ended_zero_evidence_of_life_reads_inactive():
    s, ctx = compute_status(state(last_event_ts=None, spawned_ts=None), now, run_ended=True)
    assert s == "inactive"
    assert ctx == "encerrado"


def test_run_ended_overrides_every_optimistic_branch():
    # The gap a recorded `session_end` opens: it marks the run ended with
    # NO silence requirement, so the optimistic branches (thinking, MCP
    # retry, active, starting) are reachable with a fresh timestamp. A
    # run that ended cannot have an agent mid-inference.
    recent = now - 5
    for kw in (
        dict(open_llm_call=True),                       # was "thinking"
        dict(open_mcp_retry=True),                      # was "active"
        dict(),                                         # was "active"
    ):
        s, ctx = compute_status(state(phase="hunt", last_event_ts=recent, **kw), now, run_ended=True)
        assert s == "inactive", kw
        assert "encerrado" in ctx, kw
    s, ctx = compute_status(state(last_event_ts=None, spawned_ts=now - 5), now, run_ended=True)
    assert (s, "encerrado" in ctx) == ("inactive", True)  # was "starting"


def test_run_ended_false_leaves_the_optimistic_branches_alone():
    assert compute_status(state(last_event_ts=now - 5, open_llm_call=True), now)[0] == "thinking"
    assert compute_status(state(last_event_ts=now - 5), now)[0] == "active"


def test_run_ended_keeps_a_verdict_as_plain_inactive():
    s, ctx = compute_status(
        state(phase="hunt", last_event_ts=now - 900, has_verdict=True), now, run_ended=True)
    assert (s, ctx) == ("inactive", "")


# --- format_duration: bounded minutes -> hours -> days -> phrase ---------

def test_format_duration_minutes():
    assert format_duration(90) == "2m"
    assert format_duration(45) == "1m"


def test_format_duration_hours():
    assert format_duration(90 * 60) == "2h"


def test_format_duration_days():
    assert format_duration(3 * 24 * 3600) == "3d"


def test_format_duration_absurdly_old_is_a_phrase_not_a_number():
    # The real repro this was built for: 147320 minutes (~102 days) of
    # silence rendered as "parado 147320m" -- unreadable noise, not a
    # magnitude anyone can place at a glance.
    text = format_duration(147_320 * 60)
    assert text == "há muito tempo"
    assert not any(ch.isdigit() for ch in text)


def test_format_duration_never_produces_an_unbounded_number():
    # No input, however large, should ever come back as a bare number of
    # minutes -- that is the exact bug being fixed.
    for seconds in (3600, 86_400, 30 * 86_400, 400 * 86_400, 10_000 * 86_400):
        text = format_duration(seconds)
        digits = "".join(ch for ch in text if ch.isdigit())
        assert not digits or int(digits) < 100, (seconds, text)


def test_senior_consult_agent_keeps_its_300s_stall_threshold_under_hunt_phase():
    # A senior consult now carries phase="hunt" (role in detail / `senior:` id),
    # not a "senior" pseudo-phase. Breaks if it falls back to the 240s hunt
    # threshold: silent 270s is still "active" for a senior, "stalled" for a hunter.
    senior = state(phase="hunt", id="senior:api.t.com:1", last_event_ts=now - 270)
    hunter = state(phase="hunt", id="hunt:api.t.com:1", last_event_ts=now - 270)
    assert compute_status(senior, now)[0] == "active"
    assert compute_status(hunter, now)[0] == "stalled"
    assert compute_status(
        state(phase="hunt", id="senior:api.t.com:1", last_event_ts=now - 310), now
    )[0] == "stalled"
