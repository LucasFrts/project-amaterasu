from __future__ import annotations
from pathlib import Path
from amaterasu.agent.analog_clone import clone_analog


class _Run:
    def __init__(self, fail_refs=()):
        self.calls = []
        self._fail = set(fail_refs)
    def __call__(self, argv, **kw):
        self.calls.append(argv)
        class _R:  # mimic subprocess.CompletedProcess
            pass
        r = _R()
        # a clone whose --branch is in fail set "fails"
        ref = argv[argv.index("--branch") + 1] if "--branch" in argv else ""
        r.returncode = 1 if ref in self._fail else 0
        return r


def _ref():
    return {"org_repo": "elastic/kibana", "ref": "v9.5.5"}


def test_builds_shallow_clone_argv(tmp_path):
    run = _Run()
    p = clone_analog(_ref(), cache_dir=tmp_path, run_fn=run, egress="proxy",
                     loopback_fn=lambda: False)
    assert p is not None
    argv = run.calls[0]
    assert "clone" in argv and "--depth" in argv and "1" in argv
    assert "--branch" in argv and "v9.5.5" in argv
    assert "https://github.com/elastic/kibana" in argv


def test_reuses_existing_cache(tmp_path):
    dest = tmp_path / "elastic-kibana-v9.5.5"
    dest.mkdir(parents=True)
    (dest / ".git").mkdir()
    run = _Run()
    p = clone_analog(_ref(), cache_dir=tmp_path, run_fn=run, egress="proxy",
                     loopback_fn=lambda: False)
    assert p == dest and run.calls == []   # no clone when cache present


def test_egress_off_nonloopback_skips(tmp_path):
    run = _Run()
    p = clone_analog(_ref(), cache_dir=tmp_path, run_fn=run, egress="off",
                     loopback_fn=lambda: False)
    assert p is None and run.calls == []


def test_clone_failure_returns_none(tmp_path):
    run = _Run(fail_refs=("v9.5.5", "9.5.5"))   # both variants fail
    p = clone_analog(_ref(), cache_dir=tmp_path, run_fn=run, egress="proxy",
                     loopback_fn=lambda: False)
    assert p is None


def test_v_prefix_recovery(tmp_path):
    # templated ref 'v9.5.5' fails; recovery retries '9.5.5' and succeeds
    run = _Run(fail_refs=("v9.5.5",))
    p = clone_analog(_ref(), cache_dir=tmp_path, run_fn=run, egress="proxy",
                     loopback_fn=lambda: False)
    assert p is not None
    tried = [c[c.index("--branch") + 1] for c in run.calls]
    assert tried == ["v9.5.5", "9.5.5"]
