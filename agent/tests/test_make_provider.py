from amaterasu.agent.orchestrator import _make_provider
from amaterasu.agent.deepseek.provider import DeepSeekProvider
from amaterasu.agent.provider import ClaudeCodeProvider


def test_make_provider_deepseek_default():
    p = _make_provider("deepseek", in_scope=["api.t.com"],
                       mcp_config=None, allowed_tools=None)
    assert isinstance(p, DeepSeekProvider)


def test_make_provider_claude_still_available():
    p = _make_provider("claude-code", in_scope=["api.t.com"],
                       mcp_config=None, allowed_tools=["Bash(curl:*)"])
    assert isinstance(p, ClaudeCodeProvider)


def test_make_provider_unknown_raises():
    import pytest
    with pytest.raises(ValueError):
        _make_provider("nope", in_scope=[], mcp_config=None, allowed_tools=None)
