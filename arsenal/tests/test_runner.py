from amaterasu.arsenal.runner import ToolResult, build_command, run_tool
from amaterasu.arsenal.egress.config import PROXY_URL, SCAN_CONTAINER

REG = [
    {"name": "nuclei", "category": "vuln-scan", "engine": "kali",
     "invoke": "nuclei -u {target} -silent", "target_arg": "target",
     "scope_required": True, "safety": "passive", "output": "lines",
     "when_to_use": "x", "what_for": "y", "avoid_when": "z"},
    {"name": "msfconsole", "category": "exploit", "engine": "extra",
     "invoke": "msfconsole -q -x {resource}", "target_arg": None,
     "scope_required": True, "safety": "exploit", "requires_confirmation": True,
     "output": "lines", "when_to_use": "x", "what_for": "y", "avoid_when": "z"},
]


def test_build_command_fills_target_and_extra_args():
    tool = REG[0]
    cmd = build_command(tool, "https://x.in-scope.com", ["-rate-limit", "50"])
    assert cmd[:3] == ["nuclei", "-u", "https://x.in-scope.com"]
    assert cmd[-2:] == ["-rate-limit", "50"]


def test_out_of_scope_blocks_execution():
    calls = []
    res = run_tool("nuclei", "https://evil.com", scope_file="ignored",
                   registry=REG,
                   scope_check=lambda target, sf: False,
                   exec_fn=lambda parts: calls.append(parts) or (0, "", ""))
    assert res.scope_ok is False
    assert res.ran is False
    assert res.exit_code == 126
    assert calls == []                         # exec_fn NEVER called


def test_in_scope_passive_runs():
    res = run_tool("nuclei", "https://x.in-scope.com", scope_file="ignored",
                   registry=REG,
                   scope_check=lambda target, sf: True,
                   exec_fn=lambda parts, **kw: (0, "finding-1\n", ""),
                   egress="proxy")
    assert res.scope_ok is True and res.ran is True
    assert res.exit_code == 0
    assert "finding-1" in res.stdout


def test_confirmation_gate_blocks_without_confirm():
    # in-scope target passes the scope gate, then the confirm gate blocks (125)
    res = run_tool("msfconsole", target="https://x.in-scope.com", scope_file=None,
                   confirm=False, registry=REG,
                   scope_check=lambda target, sf: True,
                   exec_fn=lambda parts: (0, "", ""))
    assert res.ran is False
    assert res.exit_code == 125


def test_confirmation_gate_allows_with_confirm():
    res = run_tool("msfconsole", target="https://x.in-scope.com", scope_file=None,
                   confirm=True, registry=REG,
                   scope_check=lambda target, sf: True,
                   exec_fn=lambda parts, **kw: (0, "session opened", ""),
                   egress="proxy")
    assert res.ran is True
    assert "session opened" in res.stdout


def test_build_command_target_is_single_token_no_arg_injection():
    # a target carrying a space + flag must stay ONE argv element, not inject "-rf"
    cmd = build_command(REG[0], "https://x.in-scope.com/ -rf", [])
    assert "https://x.in-scope.com/ -rf" in cmd       # exactly one token
    assert "-rf" not in cmd                            # not a separate injected flag


def test_scope_required_tool_blocks_when_target_missing():
    # fail-closed: a scope_required tool with no target must NOT skip the gate
    calls = []
    res = run_tool("nuclei", target=None, scope_file=None,
                   registry=REG,
                   scope_check=lambda t, s: True,
                   exec_fn=lambda parts: calls.append(parts) or (0, "", ""))
    assert res.ran is False
    assert res.exit_code == 126
    assert calls == []


def test_default_scope_check_allows_loopback_ip_when_localhost_scoped(tmp_path):
    # The vendored cbb ScopeChecker cannot match a bare IP, so a loopback-IP
    # target (http://127.0.0.1:3005/x) was DENIED even with `localhost` in scope,
    # silently refusing every scope-gated tool run (incl. the scanner_drive
    # dalfox/xsstrike confirmer) against a self-hosted target. Loopback never
    # leaves the host -> allow IFF localhost is in scope (mirrors agent ScopeGate).
    from amaterasu.arsenal.runner import _default_scope_check
    sf = tmp_path / "program.txt"
    sf.write_text("localhost\n")
    assert _default_scope_check("http://127.0.0.1:3005/nftMintListen", str(sf)) is True
    assert _default_scope_check("http://[::1]:3005/x", str(sf)) is True


def test_default_scope_check_denies_nonloopback_ip_even_with_localhost(tmp_path):
    # fail-closed: the loopback equivalence must NOT widen to a routable IP.
    from amaterasu.arsenal.runner import _default_scope_check
    sf = tmp_path / "program.txt"
    sf.write_text("localhost\n")
    assert _default_scope_check("http://10.1.2.3/x", str(sf)) is False


def test_default_scope_check_denies_loopback_when_localhost_not_scoped(tmp_path):
    from amaterasu.arsenal.runner import _default_scope_check
    sf = tmp_path / "program.txt"
    sf.write_text("example.com\n")
    assert _default_scope_check("http://127.0.0.1:3005/x", str(sf)) is False


def test_scope_check_from_patterns_allows_loopback_ip_when_localhost_scoped():
    # The orchestrator builds the hunt/recon runner_fn with
    # scope_check_from_patterns(enum_allow) (enum_allow == the in-scope
    # patterns, e.g. ["localhost"]) -- NOT _default_scope_check. So the
    # loopback-IP<->localhost equivalence must live here too, or every
    # scope-gated tool (scanner_drive dalfox/xsstrike, active-recon
    # ffuf/katana/nuclei) is DENIED against a 127.0.0.1 eval target even
    # though the ScopeGate allows it. Regression: scanner_drive emitted
    # OUT-OF-SCOPE on http://127.0.0.1:3005/* in a live eval because this
    # path lacked the equivalence that _default_scope_check already had.
    from amaterasu.arsenal.runner import scope_check_from_patterns
    chk = scope_check_from_patterns(["localhost"])
    assert chk("http://127.0.0.1:3005/nftMintListen") is True
    assert chk("http://[::1]:3005/x") is True
    assert chk("http://localhost:3005/x") is True


def test_scope_check_from_patterns_denies_nonloopback_ip_even_with_localhost():
    # fail-closed: the loopback equivalence must NOT widen to a routable IP.
    from amaterasu.arsenal.runner import scope_check_from_patterns
    chk = scope_check_from_patterns(["localhost"])
    assert chk("http://10.1.2.3/x") is False


def test_scope_check_from_patterns_denies_loopback_when_localhost_not_scoped():
    from amaterasu.arsenal.runner import scope_check_from_patterns
    chk = scope_check_from_patterns(["example.com"])
    assert chk("http://127.0.0.1:3005/x") is False


def test_unknown_tool_raises():
    import pytest
    with pytest.raises(KeyError):
        run_tool("nope", "https://x.com", registry=REG,
                 scope_check=lambda t, s: True, exec_fn=lambda p: (0, "", ""))


# --- egress layer tests (new) ---

def _reg(extra=None):
    base = {"name": "httpx", "invoke": "httpx -u {target}", "scope_required": True,
            "safety": "active"}
    if extra:
        base.update(extra)
    return [base]


def test_proxy_egress_passes_proxy_env_to_exec():
    seen = {}

    def fake_exec(parts, *, container=None, env=None, timeout=None):
        seen["parts"], seen["container"], seen["env"] = parts, container, env
        return 0, "ok", ""

    res = run_tool("httpx", "https://api.t.com", registry=_reg(),
                   scope_check=lambda *_: True, exec_fn=fake_exec, egress="proxy")
    assert res.ran is True
    assert seen["env"]["HTTP_PROXY"] == PROXY_URL


def test_raw_syn_tool_blocked_on_proxy_egress():
    res = run_tool("masscan", "1.2.3.4",
                   registry=_reg({"name": "masscan", "invoke": "masscan {target}",
                                  "raw_syn": True}),
                   scope_check=lambda *_: True, exec_fn=lambda *a, **k: (0, "", ""),
                   egress="proxy")
    assert res.ran is False
    assert res.exit_code == 126


def test_direct_raw_syn_routes_to_scan_container():
    seen = {}

    def fake_exec(parts, *, container=None, env=None, timeout=None):
        seen["container"] = container
        return 0, "", ""

    run_tool("masscan", "1.2.3.4",
             registry=_reg({"name": "masscan", "invoke": "masscan {target}",
                            "raw_syn": True}),
             scope_check=lambda *_: True, exec_fn=fake_exec, egress="direct")
    assert seen["container"] == SCAN_CONTAINER


def test_host_env_passthrough_forwards_declared_vars_to_exec(monkeypatch):
    """A tool that needs a host secret (google-dork's Custom Search key) runs via
    `docker exec` — the var only reaches it if the runner forwards it."""
    monkeypatch.setenv("GOOGLE_CSE_API_KEY", "k-123")
    # a name that can never be present (not in the host env, not in .env)
    monkeypatch.delenv("AMATERASU_ABSENT_TEST_VAR", raising=False)
    seen = {}

    def fake_exec(parts, *, container=None, env=None, timeout=None):
        seen["env"] = env
        return 0, "", ""

    reg = _reg({"name": "google-dork", "invoke": "google-dork {target}",
                "host_env_passthrough": ["GOOGLE_CSE_API_KEY",
                                         "AMATERASU_ABSENT_TEST_VAR"]})
    res = run_tool("google-dork", "https://api.t.com", registry=reg,
                   scope_check=lambda *_: True, exec_fn=fake_exec, egress="proxy")
    assert res.ran is True
    assert seen["env"]["GOOGLE_CSE_API_KEY"] == "k-123"
    # unset on the host -> silently absent, no KeyError
    assert "AMATERASU_ABSENT_TEST_VAR" not in seen["env"]
    # and the egress tier's own env is not clobbered
    assert seen["env"]["HTTP_PROXY"] == PROXY_URL


def test_no_host_env_passthrough_leaves_env_untouched():
    seen = {}

    def fake_exec(parts, *, container=None, env=None, timeout=None):
        seen["env"] = env
        return 0, "", ""

    run_tool("httpx", "https://api.t.com", registry=_reg(),
             scope_check=lambda *_: True, exec_fn=fake_exec, egress="proxy")
    assert set(seen["env"]) == {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"}


def test_off_egress_blocked_against_in_scope_target_without_allow_bare():
    res = run_tool("httpx", "https://api.t.com", registry=_reg(),
                   scope_check=lambda *_: True, exec_fn=lambda *a, **k: (0, "", ""),
                   egress="off")
    assert res.ran is False
    assert res.exit_code == 126
    assert "bare" in res.stderr.lower()


def test_run_container_agent_configures_bridge_before_waiting_on_the_tool(monkeypatch):
    import amaterasu.arsenal.strix_bridge as bridge
    from amaterasu.arsenal.runner import run_container_agent

    calls = []
    monkeypatch.setattr(bridge, "ensure_internal_network", lambda: calls.append("ensure"))
    monkeypatch.setattr(bridge, "known_network_members", lambda: (calls.append("known"), set())[1])
    monkeypatch.setattr(bridge, "wait_for_sandbox_container",
                        lambda known_containers, timeout_s: (calls.append("wait"), "sandbox_x")[1])
    monkeypatch.setattr(bridge, "configure_caido_upstream", lambda c: calls.append(("configure", c)))

    class _FakeProc:
        returncode = 0

        def communicate(self, timeout=None):
            calls.append("communicate")
            return "ok\n", ""

        def kill(self):
            calls.append("kill")

        def wait(self, timeout=None):
            pass

    monkeypatch.setattr("subprocess.Popen", lambda *a, **k: _FakeProc())

    exit_code, out, err = run_container_agent(["strix", "--target", "https://x.com"])
    assert exit_code == 0
    assert out == "ok\n"
    assert calls == ["ensure", "known", "wait", ("configure", "sandbox_x"), "communicate"]


def test_run_container_agent_aborts_before_waiting_on_the_tool_if_bridge_fails(monkeypatch):
    import amaterasu.arsenal.strix_bridge as bridge
    from amaterasu.arsenal.runner import run_container_agent

    monkeypatch.setattr(bridge, "ensure_internal_network", lambda: None)
    monkeypatch.setattr(bridge, "known_network_members", lambda: set())

    def raise_timeout(*, known_containers, timeout_s):
        raise bridge.StrixBridgeError("no new container appeared")

    monkeypatch.setattr(bridge, "wait_for_sandbox_container", raise_timeout)
    killed = []

    class _FakeProc:
        def kill(self):
            killed.append(True)

        def wait(self, timeout=None):
            pass

        def communicate(self):
            raise AssertionError("must not wait on the tool if the bridge never came up")

    monkeypatch.setattr("subprocess.Popen", lambda *a, **k: _FakeProc())

    exit_code, out, err = run_container_agent(["strix", "--target", "https://x.com"])
    assert exit_code != 0
    assert killed == [True]
    assert "egress bridge failed" in err


# ── FIX 7: per-tool wall-clock cap ────────────────────────────────────────────

def test_sqlmap_has_explicit_low_timeout():
    from amaterasu.arsenal.registry import index_by_name, load_registry
    tools = load_registry()
    assert index_by_name(tools)["sqlmap"]["timeout"] <= 120


def test_known_slow_recon_tools_have_explicit_timeouts():
    # Known-slow recon tools must not fall to the implicit 120s default
    # (ARSENAL_TOOL_DEFAULT_TIMEOUT_S). katana's legit runtime is ~150s (project memory),
    # so its explicit cap sits in [150, 300]: headroom, but never near the 420s transport
    # backstop.
    from amaterasu.arsenal.registry import index_by_name, load_registry
    idx = index_by_name(load_registry())
    for name in ("katana", "amass", "nmap", "naabu", "subfinder", "dirsearch", "gobuster"):
        assert "timeout" in idx[name], f"{name} relies on the implicit default timeout"
    assert 150 <= idx["katana"]["timeout"] <= 300


def test_run_tool_applies_default_timeout_when_tool_has_none():
    from amaterasu.agent.config import ARSENAL_TOOL_DEFAULT_TIMEOUT_S
    seen = {}
    def fake_exec(parts, *, container=None, env=None, timeout=None):
        seen["timeout"] = timeout
        return 0, "", ""
    reg = [{"name": "nuclei", "category": "vuln-scan", "engine": "kali",
            "invoke": "nuclei -u {target} -silent", "target_arg": "target",
            "scope_required": True, "safety": "passive", "output": "lines",
            "when_to_use": "x", "what_for": "y", "avoid_when": "z"}]   # no timeout: key
    run_tool("nuclei", "https://x.in-scope.com", scope_file="ignored", registry=reg,
             scope_check=lambda target, sf: True, exec_fn=fake_exec, egress="proxy")
    assert seen["timeout"] == ARSENAL_TOOL_DEFAULT_TIMEOUT_S
    assert seen["timeout"] is not None


def test_run_tool_per_tool_override_wins_over_default():
    seen = {}
    def fake_exec(parts, *, container=None, env=None, timeout=None):
        seen["timeout"] = timeout
        return 0, "", ""
    reg = [{"name": "nuclei", "category": "vuln-scan", "engine": "kali",
            "invoke": "nuclei -u {target} -silent", "target_arg": "target",
            "scope_required": True, "safety": "passive", "output": "lines",
            "timeout": 300, "when_to_use": "x", "what_for": "y", "avoid_when": "z"}]
    run_tool("nuclei", "https://x.in-scope.com", scope_file="ignored", registry=reg,
             scope_check=lambda target, sf: True, exec_fn=fake_exec, egress="proxy")
    assert seen["timeout"] == 300
