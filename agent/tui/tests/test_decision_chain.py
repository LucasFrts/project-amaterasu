"""Tests for the per-lead decision chain (Reasoning view zoom).

Spec §6.2 (c), Task 11. `chain_for(events, lead_key)` assembles one lead's
story in six ordered stages (`sinal -> teoria -> aposta -> acao ->
evidencia -> veredicto`), each sourced from real events only -- see
`views/reasoning.py`'s module-level note (right above `chain_for`) for
exactly which event types back each stage and why, verified against the
real `elog.emit(...)` call sites rather than the design doc's shorthand.

Every fixture here builds `ts` off a fixed epoch (`_ANCHOR`), same
convention as `test_view_reasoning.py`, and for the SAME reason: a test
pinned to "today" quietly breaks on some future today.
"""
from __future__ import annotations

from datetime import datetime, timezone

from amaterasu.agent.tui.views.reasoning import (
    STAGE_ORDER,
    Chain,
    all_lead_keys,
    chain_for,
    next_lead,
    render_chain_text,
)

_ANCHOR = 2_000_000_000.0
_HOST = "api.example.com"
_VCLASS = "idor"
_LEAD = "idor:/v1/users/{id}"
_AGENT = "hunt:api:1"


def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ev(etype: str, *, eid: str, ts: float, host: str = _HOST,
        agent_id: str | None = None, detail: dict | None = None) -> dict:
    ev = {"type": etype, "id": eid, "ts": _iso(ts), "host": host,
          "phase": "hunt", "detail": detail or {}}
    if agent_id:
        ev["agent_id"] = agent_id
    return ev


# -- fixtures -----------------------------------------------------------------

def full_chain_events() -> list[dict]:
    """Five of six stages present, built from the real event shapes
    (field names/placement copied off the actual `elog.emit(...)` call
    sites, not guessed). `sinal` has no real telemetry to source from
    today (see the module note above `chain_for`), so even this
    otherwise-complete lead legitimately shows it missing -- `b1` below
    is a DECOY: a weak-tier battery_oracle for this exact (host,
    vuln_class), present specifically to prove `sinal` does NOT light up
    off it (that proxy was tried and rejected -- it double-counts against
    `evidencia`, which legitimately sources from the SAME event type)."""
    return [
        # decoy for sinal -- must NOT satisfy it (see docstring above)
        _ev("battery_oracle", eid="b1", ts=_ANCHOR, detail={
            "vuln_class": _VCLASS, "tier": "weak", "url": "/v1/users/42"}),
        # teoria + aposta: the strategist's reflection on this host/class
        _ev("reflection", eid="r1", ts=_ANCHOR + 1, detail={
            "focus": _VCLASS, "impact_bet": "account takeover via idor",
            "trigger": "probe_interval"}),
        # teoria: the director reprioritizing this class
        _ev("director", eid="d1", ts=_ANCHOR + 2, detail={
            "reprioritize": [_VCLASS], "drop": [], "spawn": 0, "call": 1}),
        # acao: the dispatch that spawned this lead's hunt agent
        _ev("agent_dispatch", eid="disp1", ts=_ANCHOR + 3, agent_id=_AGENT,
            detail={"vuln_class": _VCLASS, "lead_key": _LEAD, "agent_id": _AGENT}),
        # acao: that same agent forging payloads
        _ev("payload_forge", eid="pf1", ts=_ANCHOR + 4, agent_id=_AGENT,
            detail={"vuln_class": _VCLASS, "n_scenarios": 3, "cache_hit": False}),
        # evidencia: the battery's strong-tier proof
        _ev("battery_oracle", eid="b2", ts=_ANCHOR + 5, detail={
            "vuln_class": _VCLASS, "tier": "strong", "url": "/v1/users/42"}),
        # evidencia: impact_validation's authz replay
        _ev("impact_check", eid="ic1", ts=_ANCHOR + 6, agent_id=_AGENT,
            detail={"vuln_class": _VCLASS, "verdict": "cross-account", "confidence": "strong"}),
        # evidencia: the 7-Q gate's own verdict on the candidate
        _ev("evidence", eid="ev1", ts=_ANCHOR + 7, agent_id=_AGENT,
            detail={"verdict": "candidate", "source": "cross", "reason": "",
                    "vuln_class": _VCLASS, "lead_key": _LEAD}),
        # veredicto: the senior consult on the way to closing the lead
        _ev("consult", eid="c1", ts=_ANCHOR + 8, agent_id=_AGENT,
            detail={"reason": "strong_candidate", "advice": "confirm it", "leads": [_VCLASS]}),
        # veredicto: the lead's own hunt_verdict
        _ev("hunt_verdict", eid="hv1", ts=_ANCHOR + 9, agent_id=_AGENT,
            detail={"lead_key": _LEAD, "outcome": "confirmed", "vuln_class": _VCLASS,
                    "reason": "", "cut_reason": "", "turns_used": 6}),
    ]


def mid_hunt_events() -> list[dict]:
    """The lead is dispatched and has forged payloads, but the hunt is
    still open -- no hunt_verdict, no consult, and the strategist hasn't
    reflected on it yet either. `b1` is the same sinal-decoy as
    `full_chain_events()` (see its docstring)."""
    return [
        _ev("battery_oracle", eid="b1", ts=_ANCHOR, detail={
            "vuln_class": _VCLASS, "tier": "weak", "url": "/v1/users/42"}),
        _ev("agent_dispatch", eid="disp1", ts=_ANCHOR + 1, agent_id=_AGENT,
            detail={"vuln_class": _VCLASS, "lead_key": _LEAD, "agent_id": _AGENT}),
        _ev("payload_forge", eid="pf1", ts=_ANCHOR + 2, agent_id=_AGENT,
            detail={"vuln_class": _VCLASS, "n_scenarios": 2, "cache_hit": False}),
    ]


def two_lead_events() -> list[dict]:
    """Two leads, each with its own dispatch + verdict, in event order --
    the universe `all_lead_keys`/`next_lead` cycle over."""
    return [
        _ev("agent_dispatch", eid="disp1", ts=_ANCHOR, agent_id="hunt:api:1",
            detail={"vuln_class": "idor", "lead_key": "lead-a", "agent_id": "hunt:api:1"}),
        _ev("hunt_verdict", eid="hv1", ts=_ANCHOR + 1, agent_id="hunt:api:1",
            detail={"lead_key": "lead-a", "outcome": "confirmed", "vuln_class": "idor"}),
        _ev("agent_dispatch", eid="disp2", ts=_ANCHOR + 2, agent_id="hunt:api:2",
            detail={"vuln_class": "ssrf", "lead_key": "lead-b", "agent_id": "hunt:api:2"}),
        _ev("hunt_verdict", eid="hv2", ts=_ANCHOR + 3, agent_id="hunt:api:2",
            detail={"lead_key": "lead-b", "outcome": "killed", "vuln_class": "ssrf"}),
    ]


# -- step 1: the brief's three tests, against the real API ------------------

def test_chain_orders_the_six_stages():
    assert [s.name for s in chain_for(full_chain_events(), _LEAD).stages] == list(STAGE_ORDER)


def test_incomplete_chain_marks_missing_stages_rather_than_inventing_them():
    c = chain_for(mid_hunt_events(), _LEAD)
    assert "veredicto" in c.missing_stages()
    # it must not have INVENTED a veredicto stage either -- present is
    # False and there is no text standing in for a verdict that never
    # happened.
    assert c.stage("veredicto").present is False
    assert c.stage("veredicto").lines == []


def test_chain_navigation_wraps_across_leads():
    events = two_lead_events()
    assert all_lead_keys(events) == ["lead-a", "lead-b"]
    assert next_lead(events, current="lead-b") == "lead-a"
    assert next_lead(events, current="lead-a") == "lead-b"


# -- stage-by-stage sourcing, each with a mutation check ---------------------
# For every one of these: with the event present the stage is there; with
# it removed (the "mutation") the stage goes missing. That is what proves
# the assertion actually exercises the wiring, not just a fixture that
# happens to already look right.

def test_sinal_has_no_real_telemetry_source_today():
    """Coordinator ruling (fix round 1): `sinal` must NOT proxy off
    battery_oracle, even a weak-tier one for the lead's exact
    (host, vuln_class) -- that double-counts against `evidencia`
    (same event type) and is the exact bug class this branch exists to
    stamp out: a stage reading as corroborated when it is really one
    event read twice. `full_chain_events()`'s `b1` is precisely that
    weak-tier decoy, and this stays missing with or without it."""
    events = full_chain_events()
    c = chain_for(events, _LEAD)
    assert c.stage("sinal").present is False
    assert "sinal" in c.missing_stages()

    without_decoy = [e for e in events if e["id"] != "b1"]
    c2 = chain_for(without_decoy, _LEAD)
    assert c2.stage("sinal").present is False
    assert "sinal" in c2.missing_stages()


def test_teoria_sourced_from_director_and_reflection():
    events = full_chain_events()
    c = chain_for(events, _LEAD)
    assert c.stage("teoria").present
    assert len(c.stage("teoria").source_event_ids) == 2  # d1 + r1

    without_theory = [e for e in events if e["id"] not in ("d1", "r1")]
    c2 = chain_for(without_theory, _LEAD)
    assert c2.stage("teoria").present is False


def test_aposta_sourced_from_reflections_impact_bet():
    events = full_chain_events()
    c = chain_for(events, _LEAD)
    assert c.stage("aposta").present
    assert "r1" in c.stage("aposta").source_event_ids

    without_bet = [
        {**e, "detail": {k: v for k, v in e["detail"].items() if k != "impact_bet"}}
        if e["id"] == "r1" else e
        for e in events
    ]
    c2 = chain_for(without_bet, _LEAD)
    assert c2.stage("aposta").present is False
    # teoria still stands on director alone -- the two stages are
    # independent reads of overlapping source events, not one combined gate.
    assert c2.stage("teoria").present


def test_acao_sourced_from_dispatch_and_payload_forge():
    events = full_chain_events()
    c = chain_for(events, _LEAD)
    assert c.stage("acao").present
    assert set(c.stage("acao").source_event_ids) == {"disp1", "pf1"}

    without_acao = [e for e in events if e["id"] not in ("disp1", "pf1")]
    c2 = chain_for(without_acao, _LEAD)
    assert c2.stage("acao").present is False
    # the OTHER anchor (hunt_verdict still carries this lead_key) keeps
    # host/agent_id resolvable -- losing one anchor degrades only the
    # stage it alone backed, not the whole chain's correlation.
    assert c2.host == _HOST


def test_evidencia_sourced_from_strong_battery_impact_check_and_gate():
    events = full_chain_events()
    c = chain_for(events, _LEAD)
    assert c.stage("evidencia").present
    assert set(c.stage("evidencia").source_event_ids) == {"b2", "ic1", "ev1"}

    without_evidence = [e for e in events if e["id"] not in ("b2", "ic1", "ev1")]
    c2 = chain_for(without_evidence, _LEAD)
    assert c2.stage("evidencia").present is False


def test_veredicto_sourced_from_hunt_verdict_and_consult():
    events = full_chain_events()
    c = chain_for(events, _LEAD)
    assert c.stage("veredicto").present
    assert set(c.stage("veredicto").source_event_ids) == {"c1", "hv1"}

    without_verdict = [e for e in events if e["id"] not in ("c1", "hv1")]
    c2 = chain_for(without_verdict, _LEAD)
    assert c2.stage("veredicto").present is False


# -- robustness ---------------------------------------------------------------

def test_unknown_lead_key_degrades_to_fully_missing_not_a_crash():
    c = chain_for(full_chain_events(), "no-such-lead")
    assert c.missing_stages() == list(STAGE_ORDER)
    assert c.host is None and c.vuln_class is None


def test_stage_overflow_is_capped_and_reported_not_silently_dropped():
    events = [
        _ev("agent_dispatch", eid="disp1", ts=_ANCHOR, agent_id=_AGENT,
            detail={"vuln_class": _VCLASS, "lead_key": _LEAD, "agent_id": _AGENT}),
    ] + [
        _ev("battery_oracle", eid=f"b{i}", ts=_ANCHOR + 1 + i, detail={
            "vuln_class": _VCLASS, "tier": "strong", "url": f"/v1/users/{i}"})
        for i in range(8)
    ]
    c = chain_for(events, _LEAD)
    stage = c.stage("evidencia")
    assert stage.present
    assert len(stage.lines) <= 4
    assert stage.hidden == 4  # 8 matches, 4 shown


# -- render_chain_text --------------------------------------------------------

def test_render_states_missing_stages_explicitly():
    text = render_chain_text(chain_for(mid_hunt_events(), _LEAD))
    assert "veredicto" in text
    assert "nenhum evento registrado" in text or "a execução terminou" in text
    assert "Estágios ausentes" in text


def test_render_names_the_sinal_gap_as_a_telemetry_gap_not_a_blank():
    """Coordinator ruling: the missing-sinal text must be specific enough
    to be actionable -- it must say the RUN never recorded a signal
    (a telemetry gap), not read as a generic "nothing happened yet" that
    could be misread as the hunter skipping a step."""
    text = render_chain_text(chain_for(full_chain_events(), _LEAD))
    sinal_line = next(l for l in text.splitlines() if l.startswith("[sinal]"))
    assert "o run não registrou sinal" in sinal_line
    assert "nenhum evento registrado sustenta este estágio" not in sinal_line


def test_render_on_ended_run_never_implies_the_lead_is_still_open():
    """The run_ended rule: a missing veredicto on an ENDED run must read as
    history, never as a live "ainda" (still/yet) claim."""
    c = chain_for(mid_hunt_events(), _LEAD, run_ended=True)
    text = render_chain_text(c)
    verdict_line = next(l for l in text.splitlines() if l.startswith("[veredicto]"))
    assert "a execução terminou sem um veredicto" in verdict_line
    assert "ainda" not in verdict_line


def test_render_on_live_run_says_not_yet_rather_than_ended():
    c = chain_for(mid_hunt_events(), _LEAD, run_ended=False)
    text = render_chain_text(c)
    verdict_line = next(l for l in text.splitlines() if l.startswith("[veredicto]"))
    assert "terminou" not in verdict_line
    assert "nenhum evento registrado" in verdict_line


def test_no_missing_stage_makes_a_live_claim_on_an_ended_run():
    """Review round 2: only `veredicto` used to branch on `run_ended`, so
    teoria/aposta/acao/evidencia said "ainda" (yet) on a finished run --
    the in-progress phrasing, one adverb wide. Checks EVERY missing
    stage's line, not just veredicto's."""
    c = chain_for(mid_hunt_events(), _LEAD, run_ended=True)
    assert {"sinal", "teoria", "aposta", "evidencia", "veredicto"} <= set(c.missing_stages())
    lines = render_chain_text(c).splitlines()
    checked = 0
    for stage in c.missing_stages():
        from amaterasu.agent.tui.views.reasoning import STAGE_LABELS
        line = next(l for l in lines if l.startswith(f"[{STAGE_LABELS[stage]}]"))
        assert "ainda" not in line, line
        checked += 1
    assert checked >= 5
