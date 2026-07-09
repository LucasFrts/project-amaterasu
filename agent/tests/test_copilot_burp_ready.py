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


def test_ready_but_live_seam_unwired_degrades_to_none(capsys):
    # Regression: no history_fn/detail_fn provided -> falls into the real
    # _burp_live_fns, which raises NotImplementedError (the intentional
    # deferred live-wiring seam). That must NOT crash the co-pilot loop —
    # it must degrade gracefully to None with a visible warning.
    src = copilot.burp_source_if_ready(ready_fn=lambda: True)
    assert src is None
    out = capsys.readouterr().out
    assert "not implemented" in out.lower()
