"""Tests for `narrate.py` -- deterministic Portuguese narration of events.

Spec §7, Task 10. Pins: first-person Portuguese voice (not a third-person
log with nicer words), explicit basis for inference on a stalled agent,
zero LLM calls, every event type -- registered or not -- produces a
`Paragraph`, and every paragraph links back to the raw event that produced
it (when it has one).
"""
from __future__ import annotations

import socket

import pytest

from amaterasu.agent.tui.narrate import (
    REGISTRY,
    NarrationContext,
    Paragraph,
    narrate,
    narrate_all,
    narrate_recovery,
    narrate_stall,
    register,
)

ctx = NarrationContext()


@pytest.fixture
def forbidden_provider(monkeypatch):
    """Proof narrate() never touches the network -- any real LLM call goes
    over a socket, so making `socket.socket.connect` explode is a real,
    revertible mutation check: add one `socket.create_connection(...)` call
    inside narrate.py and this goes red."""

    def _boom(*_a, **_kw):
        raise AssertionError("narrate() must never touch the network (LLM call)")

    monkeypatch.setattr(socket.socket, "connect", _boom)
    yield


# -- the brief's five tests, against the real API ----------------------------

def test_narration_is_first_person_portuguese():
    p = narrate(
        {"type": "hunt_start", "detail": {"lead": "/v1/users/{id}", "vuln_class": "idor"}},
        ctx,
    )
    assert p.text.startswith("Peguei o lead")


def test_stalled_agent_narration_states_the_inference_and_its_basis():
    """The duration and the inference are stated in plain Portuguese; the
    raw `mcp_retry` type token must NOT leak into the sentence verbatim --
    the agent says what it DID ("tentar chamar uma ferramenta..."), not
    the internal event-type identifier. The raw event stays one `↵` away
    (via `source_event_id`), which is where an identifier like that belongs."""
    p = narrate_stall(agent_id="hunt:www:3", silent_for=840, last_type="mcp_retry")
    assert "14 minutos" in p.text
    assert "mcp_retry" not in p.text
    assert "tentar chamar uma ferramenta" in p.text
    assert p.tone == "stalled"


def test_stalled_agent_narration_of_an_unknown_last_type_is_still_honest_prose():
    """A `last_type` with no entry in `_ACTIONS` still must not leak the
    raw token as if it were a verb -- the fallback phrasing names the type
    but frames it explicitly as "an event I can't describe", the same
    honesty rule the generic renderer follows."""
    p = narrate_stall(agent_id="hunt:x:1", silent_for=120, last_type="some_future_type")
    assert "2 minutos" in p.text
    assert "não sei descrever" in p.text
    assert p.tone == "stalled"


def test_recovery_paragraph_is_a_distinct_neutral_statement():
    p = narrate_recovery(agent_id="hunt:www:3", silent_for=840)
    assert "voltou a falar" in p.text
    assert "14 minutos" in p.text
    assert p.tone == "neutral"


def test_narration_never_embeds_a_raw_snake_case_detail_value():
    """Sweep: for every priority renderer, a snake_case value fed through
    a field it reads must come out humanized (spaces, not underscores) --
    never verbatim inside the sentence. Catches the exact failure mode
    the coordinator flagged (`mcp_retry` leaking into prose) across every
    renderer that echoes a `detail` value, not just `narrate_stall`."""
    import re as _re

    snake_cases = {
        "hunt_verdict": {"type": "hunt_verdict", "id": "a", "detail": {"outcome": "needs_more_evidence"}},
        "impact_check": {"type": "impact_check", "id": "b", "detail": {"vuln_class": "broken_access_control", "verdict": "idor_confirmed"}},
        "policy_deny": {"type": "policy_deny", "id": "c", "detail": {"reason": "out_of_scope_host"}},
        "payload_forge": {"type": "payload_forge", "id": "d", "detail": {"vuln_class": "ssrf_blind", "n_scenarios": 2}},
        "lead_unreachable": {"type": "lead_unreachable", "id": "e", "detail": {"lead_key": "/x", "reason": "connection_refused"}},
        "tool_degraded": {"type": "tool_degraded", "id": "f", "detail": {"tool": "burp_proxy"}},
    }
    leak = _re.compile(r"\b[a-z0-9]+(?:_[a-z0-9]+)+\b")
    for etype, event in snake_cases.items():
        p = narrate(event, ctx)
        assert not leak.search(p.text), f"{etype} leaked a raw snake_case token: {p.text!r}"


def test_unregistered_event_type_gets_readable_generic_text_not_none():
    p = narrate({"type": "brand_new_type", "detail": {"k": "v"}}, ctx)
    assert p is not None
    assert p.text  # reads as prose, not an empty/placeholder string


def test_narration_makes_no_llm_call(forbidden_provider):
    every_event_type_fixture = [
        {"type": "hunt_start", "id": "e1", "detail": {"lead": "/x"}},
        {"type": "battery_oracle", "id": "e2", "detail": {"tier": "strong"}},
        {"type": "brand_new_type", "id": "e3", "detail": {}},
    ]
    narrate_all(every_event_type_fixture, ctx)


def test_every_paragraph_links_its_source_event():
    every_event_type_fixture = [
        {"type": "hunt_start", "id": "e1", "detail": {"lead": "/x"}},
        {"type": "battery_oracle", "id": "e2", "detail": {"tier": "strong"}},
        {"type": "brand_new_type", "id": "e3", "detail": {}},
    ]
    ps = narrate_all(every_event_type_fixture, ctx)
    assert all(p.source_event_id for p in ps)


# -- coverage: every priority-listed renderer + the generic fallback --------

_PRIORITY_EVENTS: dict[str, dict] = {
    "battery_oracle": {"type": "battery_oracle", "id": "a", "detail": {"tier": "weak", "scenario": "/x"}},
    "director": {"type": "director", "id": "b", "detail": {"reprioritize": ["l1"], "drop": [], "spawn": 1, "call": 2}},
    "reflection": {"type": "reflection", "id": "c", "detail": {"focus": "idor", "impact_bet": "leak", "trigger": "wave_done"}},
    "hunt_verdict": {"type": "hunt_verdict", "id": "d", "detail": {"outcome": "confirmed", "lead_key": "/v1/x"}},
    "impact_check": {"type": "impact_check", "id": "e", "detail": {"vuln_class": "idor", "verdict": "idor", "confidence": 0.9}},
    "policy_deny": {"type": "policy_deny", "id": "f", "detail": {"reason": "out of scope"}},
    "consult": {"type": "consult", "id": "g", "detail": {"reason": "blocked", "advice": "try X"}},
    "payload_forge": {"type": "payload_forge", "id": "h", "detail": {"vuln_class": "xss", "n_scenarios": 3, "cache_hit": False}},
    "loop_detected": {"type": "loop_detected", "id": "i", "detail": {"kind": "retry"}},
    "tool_degraded": {"type": "tool_degraded", "id": "j", "detail": {"tool": "httpx"}},
    "lead_unreachable": {"type": "lead_unreachable", "id": "k", "detail": {"lead_key": "/v1/y", "reason": "timeout"}},
    "human_needed": {"type": "human_needed", "id": "l", "detail": {"reason": "token expired"}},
}


@pytest.mark.parametrize("etype", sorted(_PRIORITY_EVENTS))
def test_every_priority_event_type_has_a_registered_renderer(etype):
    assert etype in REGISTRY
    p = narrate(_PRIORITY_EVENTS[etype], ctx)
    assert isinstance(p, Paragraph)
    assert p.text
    assert p.source_event_id == _PRIORITY_EVENTS[etype]["id"]


def test_priority_list_is_really_all_registered():
    """Would fail if any of the 12 priority types from the brief were
    never actually decorated with @register -- a renderer defined but not
    wired into REGISTRY is the same silent-drop failure as having none."""
    assert set(_PRIORITY_EVENTS) <= set(REGISTRY)


def test_generic_fallback_names_the_type_without_a_kv_dump():
    """The generic fallback must read as honest prose ("I saw an event I
    can't describe"), not a `k=v` log-line dump with Portuguese words
    glued around it -- that is the exact leak the coordinator flagged."""
    p = narrate({"type": "mystery", "id": "m", "detail": {"a": 1, "b": 2}}, ctx)
    assert "mystery" in p.text
    assert "não sei descrever" in p.text
    assert "a=1" not in p.text


def test_generic_fallback_handles_missing_detail():
    p = narrate({"type": "mystery", "id": "m"}, ctx)
    assert "mystery" in p.text


def test_a_broken_custom_renderer_degrades_to_generic_not_a_crash():
    @register("_test_broken_type")
    def _boom(ev, ctx):  # noqa: ANN001
        raise RuntimeError("boom")

    try:
        p = narrate({"type": "_test_broken_type", "id": "z", "detail": {}}, ctx)
        assert p is not None
        assert p.text
    finally:
        del REGISTRY["_test_broken_type"]


def test_narrate_rejects_non_dict_defensively():
    assert narrate("not a dict", ctx) is None  # type: ignore[arg-type]


# -- tone coverage, parametrized over the registry's own real tones --------

@pytest.mark.parametrize("etype,event", sorted(_PRIORITY_EVENTS.items()))
def test_every_registered_renderer_produces_a_valid_tone(etype, event):
    p = narrate(event, ctx)
    assert p.tone in ("neutral", "weak", "stalled", "finding")


# -- bounded durations + the ended-run paragraph (2026-10-23 follow-up) ------

def test_stall_duration_is_bounded_not_a_raw_minute_count():
    from amaterasu.agent.tui.narrate import narrate_stall
    p = narrate_stall("hunt:a:1", 147_320 * 60, "tool_run")
    assert "147320" not in p.text
    assert "muito tempo" in p.text
    assert "5 minutos" in narrate_stall("a", 300, "tool_run").text
    assert "2 horas" in narrate_stall("a", 2 * 3600, "tool_run").text


def test_narrate_ended_is_past_tense_neutral_and_not_a_stall():
    from amaterasu.agent.tui.narrate import narrate_ended
    for known in (True, False):
        p = narrate_ended("hunt:a:1", 9000, "tool_run", known=known)
        assert p.tone == "neutral"
        for bad in ("travou", "travad", "não fala nada", "parado"):
            assert bad not in p.text
    assert "registrado" in narrate_ended("a", 9000, "tool_run", known=True).text
    assert "inferência" in narrate_ended("a", 9000, "tool_run", known=False).text
