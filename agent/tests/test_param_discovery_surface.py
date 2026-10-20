"""Fix B — param-discovery surface builder (recon_dispatch).

Runs arjun against param-LESS mined endpoints and re-matrixes each discovered
param into real xss/sqli injection leads (the step the first spec draft wrongly
omitted). Interfaces corrected against the real code (see ledger ruling):
arjun stdout is JSON, scope gate is an object with `.allows(url)`.
"""
from amaterasu.agent.recon_dispatch import (
    select_paramless_endpoints,
    build_param_surface,
)


class _Res:
    def __init__(self, stdout="", returncode=0):
        self.stdout = stdout
        self.returncode = returncode
        self.ok = returncode == 0


class _Gate:
    """Mirrors the real scope gate's `.allows(url) -> bool` surface."""
    def __init__(self, allow=True):
        self._allow = allow

    def allows(self, url):
        return self._allow


def test_select_skips_parameterized_and_static():
    surface = [
        {"url": "http://h/api/x", "params": []},
        {"url": "http://h/s?q=1", "params": ["q"]},
        {"url": "http://h/main.js", "params": []},
    ]
    out = select_paramless_endpoints(surface, root_url="http://h/", cap=10)
    assert "http://h/api/x" in out
    assert "http://h/" in out                      # root baseline
    assert "http://h/s?q=1" not in out             # already parameterized
    assert not any(u.endswith("main.js") for u in out)   # static excluded


def test_select_respects_cap():
    surface = [{"url": f"http://h/e{i}", "params": []} for i in range(50)]
    out = select_paramless_endpoints(surface, root_url="http://h/", cap=20)
    assert len(out) <= 20


def test_select_sensitive_endpoints_first():
    surface = [
        {"url": "http://h/public/info", "params": []},
        {"url": "http://h/admin/users", "params": []},
    ]
    out = select_paramless_endpoints(surface, root_url="http://h/", cap=10)
    # the sensitive one outranks the brochure path (root is appended last)
    assert out.index("http://h/admin/users") < out.index("http://h/public/info")


def test_build_rematrixes_discovered_param_into_xss_sqli():
    runs = []

    def fake_runner(tool, target, extra_args=()):
        runs.append((tool, target))
        return _Res(stdout='{"http://h/api/x": ["q", "search"]}')

    out = build_param_surface(["http://h/api/x"], gate=_Gate(True),
                              runner_fn=fake_runner)
    classes = {(d["vuln_class"], d["param"]) for d in out}
    assert ("xss", "q") in classes
    assert ("sqli", "q") in classes
    assert ("arjun", "http://h/api/x") in runs
    assert all(d.get("case") == "param-discovery" for d in out)


def test_build_out_of_scope_url_never_runs_tool():
    runs = []

    def fake_runner(tool, target, extra_args=()):
        runs.append(target)
        return _Res(stdout='{"u": ["q"]}')

    out = build_param_surface(["http://evil/x"], gate=_Gate(False),
                              runner_fn=fake_runner)
    assert out == []
    assert runs == []                              # fail-closed: no tool call


def test_build_empty_arjun_output_contributes_nothing():
    out = build_param_surface(["http://h/api/x"], gate=_Gate(True),
                              runner_fn=lambda t, u, extra_args=(): _Res(stdout=""))
    assert out == []


def test_build_garbage_arjun_output_does_not_raise():
    out = build_param_surface(["http://h/api/x"], gate=_Gate(True),
                              runner_fn=lambda t, u, extra_args=(): _Res(stdout="not json <<"))
    assert out == []


# ---- I2: host-cap decision ---------------------------------------------------

def test_param_discovery_allowed_decision():
    from amaterasu.agent.recon_dispatch import param_discovery_allowed
    assert param_discovery_allowed(True, True, 0, 25) is True
    assert param_discovery_allowed(False, True, 0, 25) is False      # feature off
    assert param_discovery_allowed(True, False, 0, 25) is False      # policy deny
    assert param_discovery_allowed(True, True, 25, 25) is False      # host cap hit
    assert param_discovery_allowed(True, True, 24, 25) is True       # last slot
