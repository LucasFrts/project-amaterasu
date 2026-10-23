"""Tests for Task 17 (spec §8.1): confirm-gated chat actions.

v1 scope is EXACTLY pause/resume/directive. The LLM never executes --
`ChatSession.propose()` only ever NAMES a `ProposedAction`;
`chat.execute_confirmed_action()` is the one seam that turns a CONFIRMED
action into a real effect, through the EXISTING `controls` pass-throughs
only. Every "rejected" test here asserts `spy_controls.calls == []` --
not just that an error string appears somewhere -- because the thing this
feature must never do is quietly execute anyway.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from amaterasu.agent.scope_gate import ScopeGate
from amaterasu.agent.tui.chat import (
    ChatSession,
    ChatState,
    ProposedAction,
    execute_confirmed_action,
)
from amaterasu.agent.tui.widgets.confirm import ConfirmModal, is_destructive


def _ts(i: int) -> str:
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return (base + timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ev(eid: str, i: int = 0) -> dict:
    return {"id": eid, "ts": _ts(i), "type": "tool_run", "host": None,
            "agent_id": None, "detail": {}}


def _state() -> ChatState:
    return ChatState(events=[_ev("e1")])


class SpyControls:
    def __init__(self) -> None:
        self.calls: list[tuple] = []


@pytest.fixture
def spy_controls(monkeypatch):
    """Patches the EXISTING `controls` pass-throughs `execute_confirmed_
    action` dispatches to (never a new channel) -- a test can assert the
    real control path was (or was never) reached without touching a real
    `copilot-control.json`/`directives.jsonl` on disk."""
    spy = SpyControls()
    from amaterasu.agent.tui import chat as chat_mod

    def fake_pause(apex_dir):
        spy.calls.append(("pause", str(apex_dir)))

    def fake_resume(apex_dir):
        spy.calls.append(("resume", str(apex_dir)))

    def fake_send_direction(apex_dir, *, seed_host, vuln_class=None, hint=None):
        spy.calls.append(("directive", str(apex_dir), seed_host, vuln_class, hint))

    monkeypatch.setattr(chat_mod.controls, "pause", fake_pause)
    monkeypatch.setattr(chat_mod.controls, "resume", fake_resume)
    monkeypatch.setattr(chat_mod.controls, "send_direction", fake_send_direction)
    return spy


# -- fake providers -----------------------------------------------------------

class _FixedProvider:
    event_log = None

    def __init__(self, payload: dict) -> None:
        self._payload = payload

    def complete(self, prompt, **kwargs):
        return json.dumps(self._payload)


def ProviderProposingPause(target="example.com"):
    return _FixedProvider({
        "text": "vou pausar a execução.",
        "cited_event_ids": ["e1"],
        "action": {"kind": "pause", "target": target, "summary_pt": "pausar o run"},
    })


def ProviderProposingResume(target="example.com"):
    return _FixedProvider({
        "text": "vou retomar a execução.",
        "cited_event_ids": ["e1"],
        "action": {"kind": "resume", "target": target, "summary_pt": "retomar o run"},
    })


def ProviderProposingDirective(host, *, vuln_class="ssrf", hint="tente redirects"):
    return _FixedProvider({
        "text": "vou dirigir a caça para esse host.",
        "cited_event_ids": ["e1"],
        "action": {"kind": "directive", "target": host,
                    "args": {"vuln_class": vuln_class, "hint": hint},
                    "summary_pt": "dirigir a caça"},
    })


def ProviderProposingLeadAbandon():
    return _FixedProvider({
        "text": "vou abandonar esse lead.",
        "cited_event_ids": ["e1"],
        "action": {"kind": "abandon_lead", "target": "lead-123"},
    })


def ProviderProposingRestartAgent():
    return _FixedProvider({
        "text": "vou reiniciar o agente.",
        "cited_event_ids": ["e1"],
        "action": {"kind": "restart_agent", "target": "hunt:alpha:1"},
    })


def ProviderProposingMalformedAction():
    """`action` present but not a JSON object at all -- must degrade to
    "no action proposed", never crash the whole parse."""
    return _FixedProvider({
        "text": "ok", "cited_event_ids": ["e1"], "action": "not-a-dict",
    })


def ProviderProposingPauseWithNoCitation():
    """A well-formed `pause` action, but `cited_event_ids` names nothing
    real (either absent, empty, or a fabricated id) -- the narrative
    text fails the SAME anti-goal A2 citation gate `ask()` already
    enforces, and the action must be dropped right alongside it, never
    shown on its own."""
    return _FixedProvider({
        "text": "vou pausar a execução agora.",
        "cited_event_ids": [],
        "action": {"kind": "pause", "target": "example.com",
                   "summary_pt": "pausar sem evidência"},
    })


def ProviderProposingDirectiveWithFabricatedCitation():
    return _FixedProvider({
        "text": "vou dirigir a caça.",
        "cited_event_ids": ["not-a-real-id"],
        "action": {"kind": "directive", "target": "api.example.com",
                   "args": {"vuln_class": "ssrf"}},
    })


def ProviderProposingPauseWithEmptyTextButRealCitation():
    """Grounded (a real, in-context citation) but the provider sent no
    prose at all. The drop criterion is missing EVIDENCE, not missing
    prose, so the action must survive here even though the narrative
    text does not."""
    return _FixedProvider({
        "text": "",
        "cited_event_ids": ["e1"],
        "action": {"kind": "pause", "target": "example.com"},
    })


def ProviderProposingDirectiveWithNoHost():
    """A `directive` naming no concrete target -- just as unsafe to pass
    through as an unsupported verb."""
    return _FixedProvider({
        "text": "vou dirigir a caça.", "cited_event_ids": ["e1"],
        "action": {"kind": "directive", "target": "", "args": {}},
    })


def confirm_and_run(action, apex_dir, *, scope_gate=None, log_path=None, run_ended=False):
    """Test helper mirroring the real `app.py` glue: a `ConfirmModal`
    hands back the pending action on `confirm()`, and THAT return value
    (never the raw proposal) is what reaches `execute_confirmed_action()`
    -- the same two-step `app.py` itself goes through."""
    confirmed = ConfirmModal(action).confirm()
    assert confirmed is action
    return execute_confirmed_action(
        confirmed, apex_dir, scope_gate=scope_gate, log_path=log_path, run_ended=run_ended)


def _read_last(path):
    return json.loads(path.read_text(encoding="utf-8").splitlines()[-1])


# -- Step 1: the six brief tests, made concrete ------------------------------

def test_proposed_action_is_not_executed_without_confirmation(spy_controls):
    answer = ChatSession(ProviderProposingPause(), _state()).propose("pausa isso")
    assert answer.action is not None
    assert answer.action.kind == "pause"
    assert spy_controls.calls == []


def test_confirmation_executes_through_existing_control_path(spy_controls, tmp_path):
    apex_dir = tmp_path / "example.com"
    action = ProposedAction(kind="pause", target="example.com")
    result = confirm_and_run(action, apex_dir)
    assert result == {"status": "executed"}
    assert spy_controls.calls == [("pause", str(apex_dir))]


def test_resume_confirmation_executes_through_existing_control_path(spy_controls, tmp_path):
    apex_dir = tmp_path / "example.com"
    action = ProposedAction(kind="resume", target="example.com")
    result = confirm_and_run(action, apex_dir)
    assert result == {"status": "executed"}
    assert spy_controls.calls == [("resume", str(apex_dir))]


def test_directive_confirmation_executes_through_existing_control_path(spy_controls, tmp_path):
    apex_dir = tmp_path / "example.com"
    action = ProposedAction(kind="directive", target="api.example.com",
                             args={"vuln_class": "idor", "hint": "ids sequenciais"})
    gate = ScopeGate(["example.com", "*.example.com"], [])
    result = confirm_and_run(action, apex_dir, scope_gate=gate)
    assert result == {"status": "executed"}
    assert spy_controls.calls == [
        ("directive", str(apex_dir), "api.example.com", "idor", "ids sequenciais")]


def test_proposal_outside_v1_scope_is_rejected():
    a = ChatSession(ProviderProposingLeadAbandon(), _state()).propose("abandona esse lead")
    assert a.action is None
    assert "fora do v1" in a.text


def test_restart_agent_proposal_outside_v1_scope_is_rejected():
    a = ChatSession(ProviderProposingRestartAgent(), _state()).propose("reinicia o agente")
    assert a.action is None
    assert "fora do v1" in a.text


def test_out_of_scope_host_directive_is_refused_by_code_not_llm(spy_controls, tmp_path):
    apex_dir = tmp_path / "example.com"
    action = ProposedAction(kind="directive", target="evil.com", args={"vuln_class": "ssrf"})
    gate = ScopeGate(["example.com", "*.example.com"], [])
    log_path = apex_dir / "cockpit.jsonl"
    result = confirm_and_run(action, apex_dir, scope_gate=gate, log_path=log_path)
    assert result["status"] == "refused"
    assert spy_controls.calls == []
    logged = _read_last(log_path)
    assert logged["detail"]["origin"] == "chat"
    assert logged["detail"]["status"] == "refused"


def test_confirm_modal_names_the_exact_target():
    action = ProposedAction(kind="directive", target="api.example.com",
                             args={"vuln_class": "idor"})
    assert "api.example.com" in ConfirmModal(action).render_text()


def test_chat_originated_action_is_logged_with_authorship(tmp_path):
    apex_dir = tmp_path / "example.com"
    log_path = apex_dir / "cockpit.jsonl"
    action = ProposedAction(kind="pause", target="example.com")
    execute_confirmed_action(action, apex_dir, log_path=log_path)
    logged = _read_last(log_path)
    assert logged["detail"]["origin"] == "chat"
    assert logged["detail"]["status"] == "executed"
    assert logged["detail"]["kind"] == "pause"


# -- adversarial cases beyond the brief's own six ----------------------------

def test_malformed_action_payload_is_dropped_not_passed_through(spy_controls):
    """`action` present but not an object at all -- degrades to "no action
    proposed", and the narrative answer survives untouched."""
    a = ChatSession(ProviderProposingMalformedAction(), _state()).propose("q")
    assert a.action is None
    assert a.error is None
    assert a.text == "ok"
    assert spy_controls.calls == []


def test_action_without_citation_produces_no_card_at_all(spy_controls):
    """Important #1 (coordinator review): the citation gate must not be
    bypassed for the action. A well-formed proposal with NO valid cited
    ids must drop the action outright (never flag it on the card) --
    same anti-goal A2 enforcement `ask()` already applies to the
    narrative text, now closed for the one door that skipped it."""
    a = ChatSession(ProviderProposingPauseWithNoCitation(), _state()).propose("pausa isso")
    assert a.action is None
    assert a.error is not None
    assert spy_controls.calls == []


def test_action_with_fabricated_citation_produces_no_card_at_all(spy_controls):
    """Same gate, a different way to fail it: a citation naming an id
    that does not exist in the context handed to the provider is
    rejected exactly like no citation at all."""
    a = ChatSession(
        ProviderProposingDirectiveWithFabricatedCitation(), _state()).propose("dirige")
    assert a.action is None
    assert a.error is not None
    assert spy_controls.calls == []


def test_grounded_but_textless_action_produces_no_card(spy_controls):
    """An action needs BOTH evidence and a narrative, for two different
    reasons. Here evidence is present (a real citation) but there is no
    prose: no card, because the operator would be approving a verb and a
    hostname on trust with nothing to read. The error names the
    NARRATIVE as the missing half, not the evidence."""
    a = ChatSession(
        ProviderProposingPauseWithEmptyTextButRealCitation(), _state()).propose("pausa")
    assert a.action is None
    assert a.text == ""
    assert a.error is not None
    assert "explicação" in a.error and "sem evidência" not in a.error
    assert spy_controls.calls == []


def test_textful_but_ungrounded_action_names_evidence_as_the_missing_half(spy_controls):
    """The other half, separately: prose present, no valid citation. No
    card, and the error names the EVIDENCE as what failed -- not the
    narrative -- so the two reasons are distinguishable."""
    a = ChatSession(ProviderProposingPauseWithNoCitation(), _state()).propose("pausa")
    assert a.action is None
    assert a.error is not None
    assert "sem evidência" in a.error and "explicação" not in a.error
    assert spy_controls.calls == []


def test_directive_with_no_host_is_dropped_not_passed_through(spy_controls):
    a = ChatSession(ProviderProposingDirectiveWithNoHost(), _state()).propose("dirige a caça")
    assert a.action is None
    assert "fora do v1" in a.text
    assert spy_controls.calls == []


def test_confirmation_after_run_ended_is_refused_not_executed(spy_controls, tmp_path):
    apex_dir = tmp_path / "example.com"
    log_path = apex_dir / "cockpit.jsonl"
    action = ProposedAction(kind="pause", target="example.com")
    result = confirm_and_run(action, apex_dir, log_path=log_path, run_ended=True)
    assert result["status"] == "refused"
    assert spy_controls.calls == []
    logged = _read_last(log_path)
    assert logged["detail"]["origin"] == "chat"
    assert logged["detail"]["status"] == "refused"
    assert logged["detail"]["reason"] == "run já terminou"


def test_unsupported_kind_is_refused_even_if_it_reaches_execute_directly(spy_controls, tmp_path):
    """Defense in depth: `execute_confirmed_action` never trusts a caller
    to have already filtered the kind -- even a hand-built out-of-v1
    `ProposedAction` handed to it directly is rejected, not executed."""
    apex_dir = tmp_path / "example.com"
    action = ProposedAction(kind="abandon_lead", target="lead-123")
    result = execute_confirmed_action(action, apex_dir)
    assert result["status"] == "rejected"
    assert spy_controls.calls == []


def test_destructive_kinds_are_pause_and_directive_only():
    assert is_destructive(ProposedAction(kind="pause", target="x")) is True
    assert is_destructive(ProposedAction(kind="directive", target="x")) is True
    assert is_destructive(ProposedAction(kind="resume", target="x")) is False


def test_resume_proposal_is_accepted_and_not_destructive(spy_controls):
    answer = ChatSession(ProviderProposingResume(), _state()).propose("retoma")
    assert answer.action is not None
    assert answer.action.kind == "resume"
    assert spy_controls.calls == []


def test_directive_proposal_carries_vuln_class_and_hint():
    a = ChatSession(
        ProviderProposingDirective("api.example.com"), _state()).propose("dirige")
    assert a.action is not None
    assert a.action.target == "api.example.com"
    assert a.action.args.get("vuln_class") == "ssrf"
    assert a.action.args.get("hint") == "tente redirects"
