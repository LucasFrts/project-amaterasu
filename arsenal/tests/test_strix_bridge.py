"""Unit tests for the strix egress bridge (arsenal/strix_bridge.py) — the fix
for the confirmed real-IP leak (project_strix_egress_ip_leak.md). All docker/
Caido calls are injected, so these test the pure orchestration logic (what
gets called, in what order, how failures propagate) without touching a real
container."""
import pytest

from amaterasu.arsenal.strix_bridge import (
    StrixBridgeError,
    configure_caido_upstream,
    ensure_internal_network,
    known_network_members,
    wait_for_sandbox_container,
)


class _Result:
    def __init__(self, stdout="", stderr="", returncode=0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


def test_ensure_internal_network_creates_and_connects_when_absent():
    calls = []

    def fake_run(argv):
        calls.append(argv)
        if argv[:3] == ["docker", "network", "ls"]:
            return _Result(stdout="bridge\ndocker_default\n")
        if argv[:3] == ["docker", "network", "create"]:
            return _Result()
        if argv[:3] == ["docker", "network", "inspect"]:
            return _Result(stdout="")
        if argv[:3] == ["docker", "network", "connect"]:
            return _Result()
        raise AssertionError(f"unexpected call: {argv}")

    ensure_internal_network(run_fn=fake_run)
    kinds = [c[1:3] for c in calls]
    assert ["network", "ls"] in kinds
    assert ["network", "create"] in kinds
    assert ["network", "connect"] in kinds
    create_call = next(c for c in calls if c[1:3] == ["network", "create"])
    assert "--internal" in create_call


def test_ensure_internal_network_is_idempotent_when_already_set_up():
    def fake_run(argv):
        if argv[:3] == ["docker", "network", "ls"]:
            return _Result(stdout="bridge\ndocker_default\nstrix-egress-internal\n")
        if argv[:3] == ["docker", "network", "inspect"]:
            return _Result(stdout="amaterasu-haproxy ")
        raise AssertionError(f"unexpected call when already set up: {argv}")

    ensure_internal_network(run_fn=fake_run)  # no create/connect call reachable -> no AssertionError


def test_ensure_internal_network_raises_on_create_failure():
    def fake_run(argv):
        if argv[:3] == ["docker", "network", "ls"]:
            return _Result(stdout="")
        if argv[:3] == ["docker", "network", "create"]:
            return _Result(stderr="permission denied", returncode=1)
        raise AssertionError(argv)

    with pytest.raises(StrixBridgeError, match="could not create"):
        ensure_internal_network(run_fn=fake_run)


def test_wait_for_sandbox_container_returns_the_one_new_name():
    calls = {"n": 0}

    def fake_run(argv):
        calls["n"] += 1
        if calls["n"] < 2:
            return _Result(stdout="amaterasu-haproxy ")
        return _Result(stdout="amaterasu-haproxy some_new_sandbox ")

    name = wait_for_sandbox_container(known_containers={"amaterasu-haproxy"},
                                      timeout_s=5, poll_s=0, run_fn=fake_run)
    assert name == "some_new_sandbox"


def test_wait_for_sandbox_container_raises_on_timeout():
    def fake_run(argv):
        return _Result(stdout="amaterasu-haproxy ")

    with pytest.raises(StrixBridgeError, match="no new container"):
        wait_for_sandbox_container(known_containers={"amaterasu-haproxy"},
                                   timeout_s=0.01, poll_s=0, run_fn=fake_run)


def test_wait_for_sandbox_container_refuses_to_guess_among_multiple_new_names():
    def fake_run(argv):
        return _Result(stdout="amaterasu-haproxy sandbox_a sandbox_b ")

    with pytest.raises(StrixBridgeError, match="refusing to guess"):
        wait_for_sandbox_container(known_containers={"amaterasu-haproxy"},
                                   timeout_s=5, poll_s=0, run_fn=fake_run)


def test_configure_caido_upstream_succeeds_on_ok_marker():
    def fake_exec(container, script):
        assert container == "sandbox_x"
        assert "createUpstreamProxyHttp" in script
        assert "amaterasu-haproxy" in script
        return _Result(stdout="OK\n")

    configure_caido_upstream("sandbox_x", exec_fn=fake_exec)  # no raise


def test_configure_caido_upstream_raises_on_script_failure():
    def fake_exec(container, script):
        return _Result(returncode=1, stderr="connection refused")

    with pytest.raises(StrixBridgeError, match="configuration failed"):
        configure_caido_upstream("sandbox_x", exec_fn=fake_exec)


def test_configure_caido_upstream_raises_if_ok_marker_missing():
    def fake_exec(container, script):
        return _Result(stdout="something unexpected\n", returncode=0)

    with pytest.raises(StrixBridgeError, match="configuration failed"):
        configure_caido_upstream("sandbox_x", exec_fn=fake_exec)


def test_known_network_members_parses_names():
    def fake_run(argv):
        return _Result(stdout="amaterasu-haproxy some_old_container ")

    assert known_network_members(run_fn=fake_run) == {"amaterasu-haproxy", "some_old_container"}
