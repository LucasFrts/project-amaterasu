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


class _RunEnv:
    """Records env + argv; fails refs in fail_refs."""
    def __init__(self, fail_refs=()):
        self.calls = []
        self._fail = set(fail_refs)
    def __call__(self, argv, **kw):
        self.calls.append({"argv": argv, "env": kw.get("env") or {}})
        ref = argv[argv.index("--branch") + 1] if "--branch" in argv else ""
        class _R: pass
        r = _R(); r.returncode = 1 if ref in self._fail else 0
        return r


def test_proxy_injected_into_git_env(tmp_path, monkeypatch):
    monkeypatch.delenv("AMATERASU_BROWSER_PROXY", raising=False)
    run = _RunEnv()
    clone_analog(_ref(), cache_dir=tmp_path, run_fn=run, egress="proxy",
                 loopback_fn=lambda: False)
    env = run.calls[0]["env"]
    assert env.get("HTTPS_PROXY", "").endswith(":8888"), f"no proxy in git env: {env}"
    assert env.get("HTTP_PROXY")  # both set for IP cover


def test_recovered_ref_is_cached_and_reused(tmp_path):
    # first run: templated v-ref fails, recovery clones the alt ref
    run1 = _Run(fail_refs=("v9.5.5",))
    p1 = clone_analog(_ref(), cache_dir=tmp_path, run_fn=run1, egress="proxy",
                      loopback_fn=lambda: False)
    assert p1 is not None
    (p1 / ".git").mkdir(parents=True, exist_ok=True)   # simulate the clone landing
    # second run: cache must be reused (no clone shelled), not poisoned -> None
    run2 = _Run(fail_refs=("v9.5.5",))
    p2 = clone_analog(_ref(), cache_dir=tmp_path, run_fn=run2, egress="proxy",
                      loopback_fn=lambda: False)
    assert p2 == p1, "recovered-ref cache not reused"
    assert run2.calls == [], "re-cloned despite populated cache"
