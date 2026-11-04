import os

import pytest

from amaterasu.agent import fs_safe


def test_exists_safe_true_for_a_real_file(tmp_path):
    f = tmp_path / "x.txt"
    f.write_text("x", encoding="utf-8")
    assert fs_safe.exists_safe(f) is True


def test_exists_safe_false_for_a_missing_path(tmp_path):
    assert fs_safe.exists_safe(tmp_path / "nope.txt") is False


def test_is_dir_safe_true_for_a_real_dir(tmp_path):
    assert fs_safe.is_dir_safe(tmp_path) is True


def test_is_dir_safe_false_for_a_missing_path(tmp_path):
    assert fs_safe.is_dir_safe(tmp_path / "nope") is False


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores permission bits")
def test_exists_safe_false_not_raise_on_permission_denied_parent(tmp_path):
    """`Path.exists()` raises `PermissionError` (not caught by pathlib's own
    `_IGNORED_ERRNOS`) when a PARENT directory lacks traverse (x)
    permission -- the routine root-owned-target-dir shape this module
    exists for."""
    locked = tmp_path / "locked"
    locked.mkdir()
    target = locked / "state.json"
    target.write_text("{}", encoding="utf-8")
    os.chmod(locked, 0o000)
    try:
        assert fs_safe.exists_safe(target) is False
        assert fs_safe.is_dir_safe(target) is False
    finally:
        os.chmod(locked, 0o700)
