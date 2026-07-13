from unittest.mock import patch
import subprocess
from amaterasu.agent.deepseek import sandbox
from amaterasu.arsenal.config import CONTAINER


def test_docker_shell_exec_builds_docker_argv():
    captured = {}

    class _P:
        returncode, stdout, stderr = 0, "OK", ""

    def fake_run(full, capture_output, text, timeout, **kwargs):
        captured["full"] = full
        captured["kwargs"] = kwargs
        return _P()

    with patch.object(sandbox.subprocess, "run", fake_run):
        out = sandbox.docker_shell_exec(99)("curl https://api.t.com/x")
    assert captured["full"][:4] == ["docker", "exec", CONTAINER, "sh"]
    assert captured["full"][4] == "-c"
    assert captured["full"][5] == "curl https://api.t.com/x"
    assert out == "OK"
    # tool output may be non-utf8 (e.g. nmap/binary banners); decode must not crash
    assert captured["kwargs"].get("errors") == "replace"


def test_docker_shell_exec_survives_non_utf8_output():
    """A tool emitting a stray non-utf8 byte must not crash the agent (regression:
    UnicodeDecodeError 0xcf crashed the whole orchestrator mid-hunt)."""
    class _P:
        returncode, stderr = 0, ""
        # what text=True + errors='replace' yields for a 0xcf byte
        stdout = "ab�cd"

    def fake_run(full, capture_output, text, timeout, **kwargs):
        assert kwargs.get("errors") == "replace"
        return _P()

    with patch.object(sandbox.subprocess, "run", fake_run):
        out = sandbox.docker_shell_exec(99)("nmap -sV x")
    assert "�" in out  # replacement char passed through, no exception


def test_docker_shell_exec_timeout_returns_error():
    def boom(*a, **k):
        raise subprocess.TimeoutExpired(cmd="docker", timeout=1)

    with patch.object(sandbox.subprocess, "run", boom):
        assert sandbox.docker_shell_exec(1)("curl x").startswith("ERROR")


def test_shell_runs_on_host_for_loopback_egress_off(monkeypatch):
    """--egress off + a loopback --target-base (the eval harness) must run the
    shell on the HOST, not `docker exec` — otherwise localhost:3000 resolves to the
    container's own empty loopback instead of the host's target (Bug 2)."""
    monkeypatch.setenv("AMATERASU_EGRESS", "off")
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "http://localhost:3000")
    captured = {}

    class _P:
        returncode, stdout, stderr = 0, "OK", ""

    def fake_run(full, capture_output, text, timeout, **kwargs):
        captured["full"] = full
        return _P()

    with patch.object(sandbox.subprocess, "run", fake_run):
        out = sandbox.docker_shell_exec(99)("curl http://localhost:3000/")
    assert captured["full"][:2] != ["docker", "exec"]           # host path
    assert captured["full"] == ["sh", "-c", "curl http://localhost:3000/"]
    assert out == "OK"


def test_shell_uses_container_for_real_target(monkeypatch):
    """A real internet target (egress != off) is unchanged: still container-isolated."""
    monkeypatch.setenv("AMATERASU_EGRESS", "proxy")
    monkeypatch.delenv("AMATERASU_TARGET_BASE", raising=False)
    captured = {}

    class _P:
        returncode, stdout, stderr = 0, "OK", ""

    def fake_run(full, capture_output, text, timeout, **kwargs):
        captured["full"] = full
        return _P()

    with patch.object(sandbox.subprocess, "run", fake_run):
        sandbox.docker_shell_exec(99)("curl https://example.com/")
    assert captured["full"][:2] == ["docker", "exec"]
