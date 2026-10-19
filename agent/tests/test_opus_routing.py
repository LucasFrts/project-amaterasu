"""Opus default-on routing: the senior_provider is built as a FallbackProvider
(opus primary -> deepseek fallback) by default, and None under --mock or
--senior-provider none. The same object is threaded to senior/validate/report
via `(senior_provider or provider)` at the call sites."""
import types

from amaterasu.agent import orchestrator
from amaterasu.agent.fallback_provider import FallbackProvider
from amaterasu.agent.config import MODEL_MID


class _FakeProv:
    def __init__(self):
        self.event_log = None

    def complete(self, prompt, *, model, max_turns=40, timeout=600, tools_on=False, thinking=None):
        return "x"


def _args(**kw):
    d = dict(mock=False, senior_provider="claude-code", senior_model="claude-opus-5-5")
    d.update(kw)
    return types.SimpleNamespace(**d)


def test_senior_provider_default_on_wraps_in_fallback():
    main = _FakeProv()
    sp = orchestrator._build_senior_provider(_args(), provider=main, in_scope=["x"],
                                             mcp_config=None, allowed_tools=[])
    assert isinstance(sp, FallbackProvider)
    assert sp._primary_model == "claude-opus-5-5"
    assert sp._fallback_model == MODEL_MID
    assert sp._fallback is main


def test_senior_provider_none_is_none():
    sp = orchestrator._build_senior_provider(_args(senior_provider="none"),
                                             provider=_FakeProv(), in_scope=["x"],
                                             mcp_config=None, allowed_tools=[])
    assert sp is None


def test_judgment_provider_prefers_senior_else_main():
    # The named decision the validate/report/senior call sites use — guards
    # against a silent revert to the bare main provider (which would drop opus
    # routing while still passing the suite).
    s, p = object(), object()
    assert orchestrator._judgment_provider(s, p) is s
    assert orchestrator._judgment_provider(None, p) is p


def test_senior_provider_mock_is_none():
    sp = orchestrator._build_senior_provider(_args(mock=True), provider=_FakeProv(),
                                             in_scope=["x"], mcp_config=None, allowed_tools=[])
    assert sp is None
