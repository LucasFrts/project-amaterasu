from amaterasu.agent.orchestrator import _build_runner_fn


def test_runner_fn_forwards_extra_args_to_run_tool_fn():
    calls = []

    def fake_run_tool_fn(tool, target, *, scope_check, exec_fn, egress,
                          allow_bare, auth, extra_args=()):
        calls.append((tool, target, tuple(extra_args)))
        return "ok"

    runner_fn = _build_runner_fn(
        fake_run_tool_fn, scope_check=lambda t: True, exec_fn=None, egress="off")

    result = runner_fn("nmap", "example.com", extra_args=["-p", "80,443"])
    assert result == "ok"
    assert calls == [("nmap", "example.com", ("-p", "80,443"))]


def test_runner_fn_still_works_with_two_positional_args():
    """Every existing recon_dispatch call site uses runner_fn(tool, target) —
    this must keep working unchanged."""
    calls = []

    def fake_run_tool_fn(tool, target, *, scope_check, exec_fn, egress,
                          allow_bare, auth, extra_args=()):
        calls.append((tool, target, tuple(extra_args)))
        return "ok"

    runner_fn = _build_runner_fn(
        fake_run_tool_fn, scope_check=lambda t: True, exec_fn=None, egress="off")

    runner_fn("subfinder", "example.com")
    assert calls == [("subfinder", "example.com", ())]
