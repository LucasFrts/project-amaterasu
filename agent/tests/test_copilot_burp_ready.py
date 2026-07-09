from amaterasu.agent import copilot
from amaterasu.agent.browser_backend import BurpBackend


def test_returns_none_when_burp_not_ready():
    src = copilot.burp_source_if_ready(ready_fn=lambda: False,
                                       history_fn=lambda: [], detail_fn=lambda r: {})
    assert src is None


def test_returns_burp_backend_when_ready():
    src = copilot.burp_source_if_ready(ready_fn=lambda: True,
                                       history_fn=lambda: [], detail_fn=lambda r: {})
    assert isinstance(src, BurpBackend)
