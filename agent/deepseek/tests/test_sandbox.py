from unittest.mock import patch
import subprocess
from amaterasu.agent.deepseek import sandbox
from amaterasu.arsenal.config import CONTAINER


def test_docker_shell_exec_builds_docker_argv():
    captured = {}

    class _P:
        returncode, stdout, stderr = 0, "OK", ""

    def fake_run(full, capture_output, text, timeout):
        captured["full"] = full
        return _P()

    with patch.object(sandbox.subprocess, "run", fake_run):
        out = sandbox.docker_shell_exec(99)("curl https://api.t.com/x")
    assert captured["full"][:4] == ["docker", "exec", CONTAINER, "sh"]
    assert captured["full"][4] == "-c"
    assert captured["full"][5] == "curl https://api.t.com/x"
    assert out == "OK"


def test_docker_shell_exec_timeout_returns_error():
    def boom(*a, **k):
        raise subprocess.TimeoutExpired(cmd="docker", timeout=1)

    with patch.object(sandbox.subprocess, "run", boom):
        assert sandbox.docker_shell_exec(1)("curl x").startswith("ERROR")
