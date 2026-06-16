from amaterasu.arsenal.runner import ToolResult, build_command, run_tool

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
                   exec_fn=lambda parts: (0, "finding-1\n", ""))
    assert res.scope_ok is True and res.ran is True
    assert res.exit_code == 0
    assert "finding-1" in res.stdout


def test_confirmation_gate_blocks_without_confirm():
    res = run_tool("msfconsole", target=None, scope_file=None, confirm=False,
                   registry=REG,
                   scope_check=lambda target, sf: True,
                   exec_fn=lambda parts: (0, "", ""))
    assert res.ran is False
    assert res.exit_code == 125


def test_confirmation_gate_allows_with_confirm():
    res = run_tool("msfconsole", target=None, scope_file=None, confirm=True,
                   registry=REG,
                   scope_check=lambda target, sf: True,
                   exec_fn=lambda parts: (0, "session opened", ""))
    assert res.ran is True
    assert "session opened" in res.stdout


def test_unknown_tool_raises():
    import pytest
    with pytest.raises(KeyError):
        run_tool("nope", "https://x.com", registry=REG,
                 scope_check=lambda t, s: True, exec_fn=lambda p: (0, "", ""))
