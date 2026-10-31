import os

import pytest

from amaterasu.agent import runlock as RL


def test_write_read_roundtrip(tmp_path):
    RL.write(tmp_path, pid=12345)
    assert RL.read(tmp_path) == 12345


def test_read_missing_returns_none(tmp_path):
    assert RL.read(tmp_path) is None


def test_read_corrupt_returns_none(tmp_path):
    RL.path(tmp_path).write_text("{not json", encoding="utf-8")
    assert RL.read(tmp_path) is None


def test_clear_removes_file(tmp_path):
    RL.write(tmp_path, pid=1)
    RL.clear(tmp_path)
    assert RL.read(tmp_path) is None
    RL.clear(tmp_path)  # idempotent, no raise


def test_is_running_true_when_alive_fn_says_so(tmp_path):
    RL.write(tmp_path, pid=999)
    assert RL.is_running(tmp_path, alive_fn=lambda pid: True) is True


def test_is_running_false_when_alive_fn_says_dead(tmp_path):
    RL.write(tmp_path, pid=999)
    assert RL.is_running(tmp_path, alive_fn=lambda pid: False) is False


def test_is_running_false_when_no_pidfile(tmp_path):
    assert RL.is_running(tmp_path, alive_fn=lambda pid: True) is False


def test_write_defaults_to_current_pid(tmp_path):
    RL.write(tmp_path)
    assert RL.read(tmp_path) == os.getpid()


def test_default_alive_fn_is_true_for_own_pid(tmp_path):
    RL.write(tmp_path)
    assert RL.is_running(tmp_path) is True


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores permission bits")
def test_read_degrades_to_none_not_raise_on_permission_denied_dir(tmp_path):
    """Task 8 survivor 2 widened (C6): `read`'s own `p.exists()` is not
    caught by `pathlib`'s `_IGNORED_ERRNOS` -- a root-owned apex dir
    (routine: arsenal tools run as root inside the Kali container) makes
    `is_running` (called from `HomeApp._rescan`/`_activate`/
    `_open_hunt_card`/etc.) raise `PermissionError` instead of reading as
    "not running"."""
    locked = tmp_path / "locked.com"
    locked.mkdir()
    os.chmod(locked, 0o000)
    try:
        assert RL.read(locked) is None
        assert RL.is_running(locked) is False
    finally:
        os.chmod(locked, 0o700)
