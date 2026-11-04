import pytest

from amaterasu.agent.preflight import preflight, PreflightAbort


def test_off_skips_probe_and_runs_without_burp():
    calls = []
    out = preflight(burp_mode="off", burp_url="http://x:9876", interactive=True,
                    probe=lambda u, timeout=1.0: calls.append(u) or True)
    assert out == {"burp": "off"}
    assert calls == []                       # probe never called when off


def test_auto_up_uses_burp(monkeypatch):
    monkeypatch.setenv("BURP_MCP_PROXY_JAR", "/x/burp-mcp.jar")
    out = preflight(burp_mode="auto", burp_url="http://x:9876", interactive=False,
                    probe=lambda u, timeout=1.0: True)
    assert out == {"burp": "on"}


def test_auto_up_legacy_jar_var_still_works(monkeypatch):
    monkeypatch.delenv("BURP_MCP_PROXY_JAR", raising=False)
    monkeypatch.setenv("BURP_MCP_JAR", "/x/burp-mcp.jar")   # legacy name fallback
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


import os
from amaterasu.agent.preflight import burp_ready, burp_status


def test_burp_ready_needs_reachable_and_jar(monkeypatch):
    monkeypatch.delenv("BURP_MCP_JAR", raising=False)
    monkeypatch.setenv("BURP_MCP_PROXY_JAR", "/x/burp-mcp.jar")
    assert burp_ready("http://localhost:9876", probe=lambda u, timeout=1.0: True) is True
    # reachable but no jar -> not ready
    monkeypatch.delenv("BURP_MCP_PROXY_JAR", raising=False)
    assert burp_ready("http://localhost:9876", probe=lambda u, timeout=1.0: True) is False
    # jar set but unreachable -> not ready
    monkeypatch.setenv("BURP_MCP_PROXY_JAR", "/x/burp-mcp.jar")
    assert burp_ready("http://localhost:9876", probe=lambda u, timeout=1.0: False) is False


def test_burp_status_three_cases():
    assert burp_status(jar_set=True, endpoint_up=True) == "ok"
    assert burp_status(jar_set=False, endpoint_up=True) == "no_jar"
    assert burp_status(jar_set=False, endpoint_up=False) == "no_jar"   # jar wins
    assert burp_status(jar_set=True, endpoint_up=False) == "unreachable"


def test_preflight_require_no_jar_message(monkeypatch):
    monkeypatch.delenv("BURP_MCP_JAR", raising=False)
    monkeypatch.delenv("BURP_MCP_PROXY_JAR", raising=False)
    with pytest.raises(PreflightAbort) as e:
        preflight(burp_mode="require", burp_url="http://x:9876",
                  interactive=False, probe=lambda u: True)
    assert "BURP_MCP_PROXY_JAR" in str(e.value)       # cause-specific: jar not set


def test_preflight_require_unreachable_message(monkeypatch):
    monkeypatch.setenv("BURP_MCP_PROXY_JAR", "/x/burp.jar")
    with pytest.raises(PreflightAbort) as e:
        preflight(burp_mode="require", burp_url="http://x:9876",
                  interactive=False, probe=lambda u: False)
    assert "unreachable" in str(e.value).lower()     # cause-specific: endpoint down


def test_preflight_does_not_emit_an_import_root_warning(monkeypatch):
    """`preflight()` never mentions AMATERASU_IMPORT_ROOT -- that var does
    not matter on the autonomous CLI path (ClaudeCodeProvider/McpBridge root
    their own env). The interactive mitigation lives solely at the point of
    use: the `/amaterasu-hunt` Step 0 prerequisite text in
    `plugin/assemble.py`. Fails red if `preflight()` ever starts emitting
    such a warning again."""
    monkeypatch.delenv("AMATERASU_IMPORT_ROOT", raising=False)
    logged = []
    out = preflight(burp_mode="off", burp_url="http://x:9876", interactive=False,
                     log_fn=lambda *a: logged.append(a))
    assert out == {"burp": "off"}
    assert not any("AMATERASU_IMPORT_ROOT" in msg for (msg,) in logged)
