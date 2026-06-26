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

    def fake_exec(parts, *, container=None, env=None):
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

    def fake_exec(parts, *, container=None, env=None):
        seen["container"] = container
        return 0, "", ""

    run_tool("masscan", "1.2.3.4",
             registry=_reg({"name": "masscan", "invoke": "masscan {target}",
                            "raw_syn": True}),
             scope_check=lambda *_: True, exec_fn=fake_exec, egress="direct")
    assert seen["container"] == SCAN_CONTAINER


def test_off_egress_blocked_against_in_scope_target_without_allow_bare():
    res = run_tool("httpx", "https://api.t.com", registry=_reg(),
                   scope_check=lambda *_: True, exec_fn=lambda *a, **k: (0, "", ""),
                   egress="off")
    assert res.ran is False
    assert res.exit_code == 126
    assert "bare" in res.stderr.lower()
