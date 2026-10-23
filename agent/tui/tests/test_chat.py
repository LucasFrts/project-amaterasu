"""Tests for `agent/tui/chat.py` -- Task 16 (spec §8, §14 decision 10).

Anti-goal A2, pinned here more than anywhere else in this cockpit: no
answer without traceable evidence ever reaches `ChatSession.ask()`'s
caller. Every "answer accepted" test checks the citation really is one of
the events the session was actually handed (`state.event_ids` /
`ctx.events`), never just that SOME list is non-empty.
"""
from __future__ import annotations

import json

from amaterasu.agent import config
from amaterasu.agent.provider import FakeProvider
from amaterasu.agent.tui.chat import (
    MAX_CONTEXT_EVENTS,
    Answer,
    ChatSession,
    ChatState,
    build_context,
    resolve_chat_provider,
)


def _ev(eid, ts, *, type_="tool_run", host=None, agent_id=None, detail=None):
    return {"id": eid, "ts": ts, "type": type_, "host": host,
            "agent_id": agent_id, "detail": detail or {}}


def _ts(i: int) -> str:
    # Monotonically increasing, valid ISO timestamps -- `i` seconds after a
    # fixed anchor, so ordering/window-math is deterministic in every test.
    from datetime import datetime, timedelta, timezone
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return (base + timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _state(events):
    return ChatState(events=events)


# -- Step 1: the five brief tests, made concrete -----------------------------

def test_answer_cites_the_events_it_used():
    events = [
        _ev("e1", _ts(0), type_="finding", host="x.example.com",
            detail={"vuln_class": "xss"}),
        _ev("e2", _ts(1), type_="hunt_verdict", host="x.example.com",
            detail={"outcome": "capped", "cut_reason": "waf_block"}),
    ]
    state = _state(events)
    provider = FakeProvider(responses=[json.dumps({
        "text": "o xss travou porque o WAF bloqueou as tentativas.",
        "cited_event_ids": ["e1", "e2"],
    })])
    a = ChatSession(provider, state).ask("por que o xss travou?")
    assert a.error is None
    assert a.cited_event_ids and all(e in state.event_ids for e in a.cited_event_ids)
    assert a.text


def test_answer_without_citations_is_not_returned():
    class ProviderReturningUnsourcedText:
        event_log = None

        def complete(self, prompt, **kwargs):
            # Fluent, specific, plausible -- and entirely unsourced. This
            # is the exact failure mode the whole feature exists to block.
            return "O XSS travou por causa de um WAF agressivo no host."

    state = _state([_ev("e1", _ts(0))])
    a = ChatSession(ProviderReturningUnsourcedText(), state).ask("q")
    assert a.error and a.text == ""
    assert a.cited_event_ids == []


def test_answer_with_fabricated_citation_is_not_returned():
    """A citation naming an id that does NOT exist in the context handed to
    the provider must be rejected exactly like no citation at all -- a
    model that hallucinates a plausible-looking id is the same failure
    mode as one that cites nothing."""
    state = _state([_ev("e1", _ts(0))])
    provider = FakeProvider(responses=[json.dumps({
        "text": "algo aconteceu.", "cited_event_ids": ["e-does-not-exist"],
    })])
    a = ChatSession(provider, state).ask("q")
    assert a.error and a.text == ""


def test_chat_writes_to_cockpit_log_not_run_log(tmp_path):
    apex_dir = tmp_path / "acme.com"
    apex_dir.mkdir()
    events_jsonl = apex_dir / "events.jsonl"
    original = '{"id": "e1", "type": "finding"}\n'
    events_jsonl.write_text(original, encoding="utf-8")
    cockpit = apex_dir / "cockpit.jsonl"

    state = _state([_ev("e1", _ts(0))])
    provider = FakeProvider(responses=[json.dumps({
        "text": "resposta.", "cited_event_ids": ["e1"],
    })])
    ChatSession(provider, state, log_path=cockpit).ask("q")

    assert cockpit.exists()
    logged = json.loads(cockpit.read_text(encoding="utf-8").splitlines()[-1])
    assert logged["question"] == "q"
    assert "cost_usd" in logged and "latency_s" in logged
    assert events_jsonl.read_text(encoding="utf-8") == original


def test_provider_failure_degrades_visibly_and_does_not_raise():
    class ProviderRaising402:
        event_log = None

        def complete(self, prompt, **kwargs):
            raise RuntimeError("402 insufficient balance")

    state = _state([_ev("e1", _ts(0))])
    a = ChatSession(ProviderRaising402(), state).ask("q")
    assert a.error and "402" in a.error
    assert a.text == ""
    assert a.cited_event_ids == []


def test_provider_timeout_degrades_visibly_and_does_not_raise():
    class ProviderTimingOut:
        event_log = None

        def complete(self, prompt, **kwargs):
            raise TimeoutError("read timed out")

    state = _state([_ev("e1", _ts(0))])
    a = ChatSession(ProviderTimingOut(), state).ask("q")
    assert a.error and "timed out" in a.error
    assert a.text == ""


def test_context_is_scoped_to_selection_not_whole_log():
    # 19,000 events spread an hour apart (far outside any 600s window) plus
    # a dense cluster near "now" on the focused host -- the retrieval must
    # shrink to the cluster, not the whole log.
    big = [
        _ev(f"old{i}", _ts(i * 3600), host="other.example.com")
        for i in range(18900)
    ]
    cluster = [
        _ev(f"recent{i}", _ts(18900 * 3600 + i), host="api.example.com")
        for i in range(100)
    ]
    events = big + cluster
    now = _parse_ts_for_test(cluster[-1]["ts"])
    ctx = build_context(events, focus_host="api.example.com", window_s=600, now=now)
    assert len(ctx.events) < 500
    assert all(ev["host"] == "api.example.com" for ev in ctx.events)


def _parse_ts_for_test(raw: str) -> float:
    from datetime import datetime, timezone
    return datetime.strptime(raw, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


# -- additional coverage -------------------------------------------------

def test_build_context_caps_at_max_context_events():
    now_s = 1_000_000.0
    events = [
        _ev(f"e{i}", _ts(i), host="x.example.com") for i in range(300)
    ]
    now = _parse_ts_for_test(_ts(299))
    ctx = build_context(events, focus_host="x.example.com", window_s=100000, now=now)
    assert len(ctx.events) == MAX_CONTEXT_EVENTS
    assert ctx.truncated == 300 - MAX_CONTEXT_EVENTS


def test_build_context_never_includes_events_outside_the_window():
    now = _parse_ts_for_test(_ts(1000))
    events = [_ev("far", _ts(0)), _ev("near", _ts(999))]
    ctx = build_context(events, window_s=60, now=now)
    ids = [ev["id"] for ev in ctx.events]
    assert "near" in ids
    assert "far" not in ids


def test_answer_header_reports_model_cost_and_latency_fields():
    state = _state([_ev("e1", _ts(0))])
    provider = FakeProvider(responses=[json.dumps({
        "text": "ok.", "cited_event_ids": ["e1"],
    })])
    a = ChatSession(provider, state, model="deepseek-flash").ask("q")
    assert a.model == "deepseek-flash"
    assert a.latency_s >= 0.0
    assert isinstance(a, Answer)


def test_cost_is_a_named_gap_when_the_provider_never_measures_it():
    """`FakeProvider` never surfaces `last_cost_usd` and never carries a
    real `cost_usd` through its own `event_log.emit` detail -- the answer's
    `cost` must stay `None` (an honest "not measured"), never a fabricated
    `0.0` that would read as a real zero-cost measurement."""
    state = _state([_ev("e1", _ts(0))])
    provider = FakeProvider(responses=[json.dumps({
        "text": "ok.", "cited_event_ids": ["e1"],
    })])
    a = ChatSession(provider, state).ask("q")
    assert a.cost is None


# -- provider/model resolution follows the repo's own configuration -------

def test_resolve_chat_provider_follows_the_configured_default_provider():
    """Whatever `config.DEFAULT_PROVIDER` actually is (this repo's default
    is "hybrid" per CLAUDE.md), the chat panel must resolve a provider for
    THAT path, not a provider the rest of the system was never configured
    to use. Would fail if this module pinned e.g. `ClaudeCodeProvider`
    unconditionally."""
    provider, model = resolve_chat_provider()
    if config.DEFAULT_PROVIDER == "hybrid":
        from amaterasu.agent.ollama_provider import HybridProvider
        assert isinstance(provider, HybridProvider)
        assert model == config.MODEL_CHEAP
    elif config.DEFAULT_PROVIDER == "deepseek":
        from amaterasu.agent.deepseek.provider import DeepSeekProvider
        assert isinstance(provider, DeepSeekProvider)
        assert model == config.MODEL_CHEAP
    elif config.DEFAULT_PROVIDER == "claude-code":
        from amaterasu.agent.provider import ClaudeCodeProvider
        assert isinstance(provider, ClaudeCodeProvider)
        assert model == config.MODEL_HAIKU_FALLBACK


def test_resolve_chat_provider_never_grants_real_shell_execution():
    """DeepSeek-family providers (the default `hybrid` path routes through
    one) always offer a shell-tool schema to the model -- there is no
    config knob to omit it (`agent/deepseek/tools.py`'s own allowlist is
    documented as "not yet enforced"). The chat panel's own `shell_exec`
    override is the real backstop: even if the model calls the tool, it
    must never actually run a command."""
    provider, _model = resolve_chat_provider()
    ds = getattr(provider, "_deepseek", provider)
    executor = getattr(ds, "_executor", None)
    if executor is None:
        return  # claude-code path: no tool executor exists at all
    result = executor._shell_exec("echo should-never-run")
    assert "desabilitadas" in result
    assert "should-never-run" not in result
    # Defense in depth: even if the refusal above were ever removed, the
    # scope gate must still be fail-closed (no in-scope host at all).
    assert ds._gate.in_patterns == []


def test_no_citations_available_means_no_answer_even_with_fluent_text():
    """Provider returns well-formed JSON but an empty citation list --
    still rejected, same as a non-JSON unsourced answer."""
    state = _state([_ev("e1", _ts(0))])
    provider = FakeProvider(responses=[json.dumps({
        "text": "uma explicação bem convincente.", "cited_event_ids": [],
    })])
    a = ChatSession(provider, state).ask("q")
    assert a.error and a.text == ""
