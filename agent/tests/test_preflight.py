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


from amaterasu.agent.mcp.rooting import import_root
from amaterasu.agent.preflight import (
    import_root_env_set, import_root_env_status, warn_if_import_root_unset,
)


def test_import_root_env_set_reflects_the_var(monkeypatch):
    monkeypatch.delenv("AMATERASU_IMPORT_ROOT", raising=False)
    assert import_root_env_set() is False
    monkeypatch.setenv("AMATERASU_IMPORT_ROOT", "/some/root")
    assert import_root_env_set() is True


def test_import_root_env_status_unset(monkeypatch):
    monkeypatch.delenv("AMATERASU_IMPORT_ROOT", raising=False)
    assert import_root_env_status() == "unset"


def test_import_root_env_status_correct_when_value_matches_real_root(monkeypatch):
    monkeypatch.setenv("AMATERASU_IMPORT_ROOT", str(import_root()))
    assert import_root_env_status() == "correct"


def test_import_root_env_status_wrong_when_set_but_not_the_real_root(monkeypatch):
    """Round 2 review findings 3/4/6, all proven live: '/some/root' (the value
    the round-1 tests used for the "set, so skip the warning" branch) is
    never actually the amaterasu import root -- it is the dangerous
    wrong-but-set case, not a valid one. Fails red against a presence-only
    predicate (`bool(os.environ.get(...))`), which would call this 'set' and
    therefore 'fine'."""
    monkeypatch.setenv("AMATERASU_IMPORT_ROOT", "/some/root")
    assert import_root_env_status() == "wrong"


def test_import_root_env_status_wrong_for_a_single_space(monkeypatch):
    """Probed live by a round 2 reviewer: a single space is truthy, so a
    presence-only check (`bool(...)`) calls it 'set' with no further
    scrutiny, even though it is fatal to every python MCP child."""
    monkeypatch.setenv("AMATERASU_IMPORT_ROOT", " ")
    assert import_root_env_status() == "wrong"


def test_warn_if_import_root_unset_warns_when_unset(monkeypatch):
    """Finding 5 (Task 7 round 1): nothing anywhere warned an operator that an
    interactive /amaterasu-hunt session needs AMATERASU_IMPORT_ROOT exported.
    Fails red without `warn_if_import_root_unset` actually checking the env
    (e.g. a version that always warns, or never warns)."""
    monkeypatch.delenv("AMATERASU_IMPORT_ROOT", raising=False)
    calls = []
    warn_if_import_root_unset(log_fn=lambda *a: calls.append(a))
    assert len(calls) == 1
    assert "AMATERASU_IMPORT_ROOT" in calls[0][0]
    # Finding 2/3: the remediation line must be the real, absolute, correct
    # root -- never a cwd-relative shell expression, which is wrong at this
    # call site's own cwd (the autonomous CLI runs from the PARENT dir, which
    # IS the import root, so `$(cd .. && pwd)` is the grandparent).
    assert f'export AMATERASU_IMPORT_ROOT="{import_root()}"' in calls[0][0]
    assert "$(cd .. && pwd)" not in calls[0][0]


def test_warn_if_import_root_unset_silent_when_correctly_set(monkeypatch):
    monkeypatch.setenv("AMATERASU_IMPORT_ROOT", str(import_root()))
    calls = []
    warn_if_import_root_unset(log_fn=lambda *a: calls.append(a))
    assert calls == []


def test_warn_if_import_root_unset_warns_when_wrong_but_set(monkeypatch):
    """Round 2 review findings 3/4/6: a wrong-but-set value is the dangerous,
    silent case under a presence-only check -- it still kills every
    interactive python MCP server, but a check that only asks "is it set"
    says nothing. Fails red against `import_root_env_set()`-gated logic."""
    monkeypatch.setenv("AMATERASU_IMPORT_ROOT", "/totally/wrong/path")
    calls = []
    warn_if_import_root_unset(log_fn=lambda *a: calls.append(a))
    assert len(calls) == 1
    assert "/totally/wrong/path" in calls[0][0]
    assert str(import_root()) in calls[0][0]


def test_preflight_does_not_emit_the_import_root_warning(monkeypatch):
    """Round 2 review finding 5, proven live: the round-1 fix made
    `preflight()` call `warn_if_import_root_unset()` unconditionally, so it
    printed on 100% of autonomous runs (every --mock run, every eval run,
    every --burp off run) -- standing noise sitting two lines above the one
    warning that actually costs the hunt evidence ('Burp MCP unavailable').
    Fails red if `preflight()` regains that unconditional call: this asserts
    the warning text is ABSENT even when the var is unset, for the exact
    path (`burp_mode='off'`, nothing exported) a reviewer probed live."""
    monkeypatch.delenv("AMATERASU_IMPORT_ROOT", raising=False)
    logged = []
    out = preflight(burp_mode="off", burp_url="http://x:9876", interactive=False,
                     log_fn=lambda *a: logged.append(a))
    assert out == {"burp": "off"}
    assert not any("AMATERASU_IMPORT_ROOT" in msg for (msg,) in logged)
