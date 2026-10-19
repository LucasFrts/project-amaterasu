"""The autonomous CLI defaults to the 3-way hybrid provider (ollama CHEAP tier ->
deepseek bulk/fallback -> opus senior via --senior-provider). The flip changes
only the default; an explicit --provider choice is honored verbatim."""
from amaterasu.agent import orchestrator
from amaterasu.agent import config


def test_parser_provider_defaults_to_hybrid():
    args = orchestrator._build_parser().parse_args(["apex.com", "--scope", "x"])
    assert args.provider == "hybrid"


def test_config_default_provider_is_hybrid():
    assert config.DEFAULT_PROVIDER == "hybrid"


def test_provider_explicit_deepseek_honored():
    args = orchestrator._build_parser().parse_args(
        ["apex.com", "--scope", "x", "--provider", "deepseek"])
    assert args.provider == "deepseek"
