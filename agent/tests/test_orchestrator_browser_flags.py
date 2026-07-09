"""--browser-driver / --browser-provider let the operator pick the browser
backend (agent-browser default, chrome-devtools fallback) and gate cloud
browser providers, threaded through the orchestrator CLI."""
import pytest

from amaterasu.agent.orchestrator import _build_parser


def test_browser_driver_defaults_agent_browser():
    args = _build_parser().parse_args(["acme.com", "--scope", "s"])
    assert args.browser_driver == "agent-browser"


def test_browser_provider_defaults_chrome_cdp():
    args = _build_parser().parse_args(["acme.com", "--scope", "s"])
    assert args.browser_provider == "chrome-cdp"


def test_browser_driver_accepts_chrome_devtools():
    args = _build_parser().parse_args(
        ["x", "--scope", "s", "--browser-driver", "chrome-devtools"])
    assert args.browser_driver == "chrome-devtools"


def test_browser_provider_rejects_unknown():
    with pytest.raises(SystemExit):
        _build_parser().parse_args(["x", "--scope", "s", "--browser-provider", "bogus"])
