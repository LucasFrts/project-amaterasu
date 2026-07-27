from amaterasu.agent.recon_dispatch import HOST_ENUM_TOOLS, dispatch_host_enum_stages


class _Res:
    def __init__(self, stdout=""):
        self.stdout = stdout


class _AllowAll:
    def allows(self, url):
        return True


def test_host_enum_tools_set_is_exactly_the_five_registered_tools():
    assert HOST_ENUM_TOOLS == frozenset({"amass", "assetfinder", "findomain", "shuffledns", "dnsx"})


def test_dispatch_runs_only_host_enum_stages():
    stages = [{"tool": "amass", "host": "example.com", "reason": "wildcard zone"},
              {"tool": "naabu", "host": "a.example.com", "reason": "no WAF"}]
    calls = []

    def runner_fn(tool, target):
        calls.append(tool)
        return _Res(stdout="new.example.com\n")

    result = dispatch_host_enum_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert calls == ["amass"]   # naabu is NOT a host-enum tool, must not be called
    assert result == [("new.example.com", "core")]


def test_dispatch_dedupes_hosts_across_multiple_stages():
    stages = [{"tool": "amass", "host": "example.com", "reason": "r1"},
              {"tool": "assetfinder", "host": "example.com", "reason": "r2"}]

    def runner_fn(tool, target):
        return _Res(stdout="shared.example.com\nshared.example.com\n")

    result = dispatch_host_enum_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert result == [("shared.example.com", "core")]


def test_dispatch_drops_invalid_and_out_of_scope_hosts():
    stages = [{"tool": "dnsx", "host": "example.com", "reason": "r"}]

    class _DenyAll:
        def allows(self, url):
            return False

    def runner_fn(tool, target):
        return _Res(stdout="good.example.com\nby participating you agree\n")

    result = dispatch_host_enum_stages(stages, gate=_DenyAll(), runner_fn=runner_fn)
    assert result == []   # gate denies everything, even the syntactically valid host


def test_dispatch_handles_empty_stages_list():
    assert dispatch_host_enum_stages([], gate=_AllowAll(), runner_fn=lambda t, x: _Res()) == []


def test_dispatch_ignores_tool_result_when_runner_raises():
    def runner_fn(tool, target):
        raise RuntimeError("tool crashed")
    # Must not raise -- a single stage's tool failure must not abort the others.
    stages = [{"tool": "amass", "host": "example.com", "reason": "r"}]
    assert dispatch_host_enum_stages(stages, gate=_AllowAll(), runner_fn=runner_fn) == []


def test_dispatch_never_calls_runner_on_an_out_of_scope_target():
    """The theory's `host` (the enumeration TARGET) is LLM-chosen -- unlike
    recon.discover(), whose targets come deterministically from the scope
    file. It must be gated BEFORE dispatch, not just its results after --
    otherwise a theory naming an out-of-scope zone as the enum target would
    run a real tool against it."""
    stages = [{"tool": "amass", "host": "out-of-scope.evil.com", "reason": "r"}]
    calls = []

    def runner_fn(tool, target):
        calls.append((tool, target))
        return _Res(stdout="whatever.example.com\n")

    class _DenyAll:
        def allows(self, url):
            return False

    result = dispatch_host_enum_stages(stages, gate=_DenyAll(), runner_fn=runner_fn)
    assert calls == []   # runner_fn must never be called for an out-of-scope target
    assert result == []
