"""Fix B wiring — param_discovery_for_host composes policy/select/build with
counts for telemetry + health grading. (The orchestrator call site is a one-line
use of this helper; the helper carries the testable logic — ledger ruling.)"""
from amaterasu.agent.recon_dispatch import param_discovery_for_host


class _Res:
    def __init__(self, stdout=""):
        self.stdout = stdout
        self.returncode = 0
        self.ok = True


class _Gate:
    def __init__(self, allow=True):
        self._allow = allow

    def allows(self, url):
        return self._allow


def _fake_runner(tool, target, extra_args=()):
    return _Res(stdout='{"u": ["q"]}')


def test_disabled_returns_zeros_and_runs_nothing():
    runs = []

    def runner(tool, target, extra_args=()):
        runs.append(target)
        return _Res('{"u":["q"]}')

    res = param_discovery_for_host(
        [{"url": "http://h/api/x", "params": []}], root_url="http://h/",
        gate=_Gate(True), runner_fn=runner, allowed=False, endpoint_cap=20)
    assert res == {"surface": [], "endpoints_probed": 0, "params_found": 0}
    assert runs == []


def test_enabled_discovers_and_rematrixes_with_counts():
    res = param_discovery_for_host(
        [{"url": "http://h/api/x", "params": []}], root_url="http://h/",
        gate=_Gate(True), runner_fn=_fake_runner, allowed=True, endpoint_cap=20)
    classes = {(d["vuln_class"], d["param"]) for d in res["surface"]}
    assert ("xss", "q") in classes
    assert res["endpoints_probed"] >= 1
    assert res["params_found"] >= 1


def test_out_of_scope_probes_nothing():
    res = param_discovery_for_host(
        [{"url": "http://h/api/x", "params": []}], root_url="http://h/",
        gate=_Gate(False), runner_fn=_fake_runner, allowed=True, endpoint_cap=20)
    assert res["endpoints_probed"] == 0
    assert res["surface"] == []
