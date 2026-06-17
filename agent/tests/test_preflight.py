import pytest

from amaterasu.agent.preflight import preflight, PreflightAbort


def test_off_skips_probe_and_runs_without_burp():
    calls = []
    out = preflight(burp_mode="off", burp_url="http://x:9876", interactive=True,
                    probe=lambda u, timeout=1.0: calls.append(u) or True)
    assert out == {"burp": "off"}
    assert calls == []                       # probe never called when off


def test_auto_up_uses_burp():
    out = preflight(burp_mode="auto", burp_url="http://x:9876", interactive=False,
                    probe=lambda u, timeout=1.0: True)
    assert out == {"burp": "on"}


def test_require_down_aborts():
    with pytest.raises(PreflightAbort):
        preflight(burp_mode="require", burp_url="http://x:9876", interactive=True,
                  probe=lambda u, timeout=1.0: False)


def test_auto_down_headless_aborts_no_silent_run():
    with pytest.raises(PreflightAbort):
        preflight(burp_mode="auto", burp_url="http://x:9876", interactive=False,
                  probe=lambda u, timeout=1.0: False, log_fn=lambda *a: None)


def test_auto_down_interactive_yes_runs_without_burp():
    out = preflight(burp_mode="auto", burp_url="http://x:9876", interactive=True,
                    probe=lambda u, timeout=1.0: False,
                    input_fn=lambda _prompt: "y", log_fn=lambda *a: None)
    assert out == {"burp": "off"}


def test_auto_down_interactive_no_aborts():
    with pytest.raises(PreflightAbort):
        preflight(burp_mode="auto", burp_url="http://x:9876", interactive=True,
                  probe=lambda u, timeout=1.0: False,
                  input_fn=lambda _prompt: "", log_fn=lambda *a: None)
