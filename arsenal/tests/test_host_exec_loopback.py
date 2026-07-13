from amaterasu.arsenal.runner import run_tool, HOST_EXEC, CONTAINER


def _capture_exec():
    seen = {}
    def _exec(parts, *, container=CONTAINER, env=None, timeout=None):
        seen["container"] = container
        seen["parts"] = parts
        return 0, "{}", ""
    return _exec, seen


def test_loopback_runs_on_host(monkeypatch):
    exec_fn, seen = _capture_exec()
    run_tool("httpx-fp", "http://localhost:3000", egress="off",
             scope_check=lambda t, sf: True, exec_fn=exec_fn)
    assert seen["container"] == HOST_EXEC


def test_external_runs_in_container(monkeypatch):
    exec_fn, seen = _capture_exec()
    # external under egress off is normally refused; allow_bare to reach exec
    run_tool("httpx-fp", "https://example.com", egress="off", allow_bare=True,
             scope_check=lambda t, sf: True, exec_fn=exec_fn)
    assert seen["container"] == CONTAINER


def test_host_exec_default_exec_no_docker(monkeypatch):
    # _default_exec with the HOST_EXEC sentinel must not prefix `docker exec`.
    import amaterasu.arsenal.runner as r
    calls = {}
    def fake_run(full, **kw):
        calls["full"] = full
        class P: returncode = 0; stdout = "ok"; stderr = ""
        return P()
    monkeypatch.setattr(r.subprocess, "run", fake_run)
    r._default_exec(["echo", "hi"], container=r.HOST_EXEC)
    assert calls["full"][:2] != ["docker", "exec"]
    assert calls["full"] == ["echo", "hi"]
