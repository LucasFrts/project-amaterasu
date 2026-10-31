"""Tests for `amaterasu.agent.tui.home.spawn.default_spawn` -- Task 8
survivor 1 (deduplicated spawn with degrade-don't-raise log setup and a
closed parent handle on every path)."""
from __future__ import annotations

import os
import subprocess

import pytest

from amaterasu.agent.tui.home import spawn as S


def _runner_argv(scope_dir, tool="httpx") -> list[str]:
    # A real `python3 -c ...` subprocess (prints and exits harmlessly) that
    # ALSO satisfies `picker.tool_log_path`'s argv-shape detection
    # ("amaterasu.arsenal.runner", "run", "--scope" present) -- never an
    # actual arsenal runner invocation, no network traffic.
    return ["python3", "-c", "print('hi')", "-m", "amaterasu.arsenal.runner", "run", tool,
            "--target", "a.com", "--scope", str(scope_dir), "--egress", "proxy"]


def test_success_path_closes_the_parent_log_handle(tmp_path):
    scope_dir = tmp_path / "a.com"
    scope_dir.mkdir()
    argv = _runner_argv(scope_dir)
    proc = S.default_spawn(argv)
    try:
        proc.wait(timeout=5)
        assert proc.log_setup_error is None
        assert proc.tool_log_path is not None
        assert proc.tool_log_path.exists()
        # The parent's own fd to the log file must be closed -- not just
        # the Popen-side dup. Verify via /proc that no open fd of this
        # process still points at the log path (best-effort: skip if
        # /proc is unavailable).
        fd_dir = f"/proc/{os.getpid()}/fd"
        if os.path.isdir(fd_dir):
            targets = []
            for fd in os.listdir(fd_dir):
                try:
                    targets.append(os.readlink(os.path.join(fd_dir, fd)))
                except OSError:
                    pass
            assert str(proc.tool_log_path) not in targets
    finally:
        try:
            proc.wait(timeout=5)
        except Exception:
            pass


def test_hunt_argv_has_no_log_path_and_is_not_redirected(tmp_path):
    argv = ["true"]
    proc = S.default_spawn(argv)
    try:
        proc.wait(timeout=5)
        assert proc.tool_log_path is None
        assert proc.log_setup_error is None
    finally:
        try:
            proc.wait(timeout=5)
        except Exception:
            pass


def test_evidence_dir_blocked_by_a_file_falls_back_not_raises(tmp_path):
    """`evidence` existing as a plain FILE makes `mkdir(parents=True,
    exist_ok=True)` raise `FileExistsError` (an `OSError` subclass) -- the
    old code had no `except OSError` around this at all."""
    scope_dir = tmp_path / "a.com"
    scope_dir.mkdir()
    (scope_dir / "evidence").write_text("not a directory", encoding="utf-8")
    argv = _runner_argv(scope_dir)
    proc = S.default_spawn(argv)  # must not raise
    try:
        proc.wait(timeout=5)
        # Falls back to a path directly under the apex dir (not inside the
        # file-blocked `evidence/`).
        assert proc.tool_log_path is not None
        assert proc.tool_log_path.parent == scope_dir
        assert proc.log_setup_error is None
    finally:
        try:
            proc.wait(timeout=5)
        except Exception:
            pass


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores permission bits")
def test_evidence_dir_unwritable_and_apex_dir_also_unwritable_degrades_to_none(tmp_path):
    """When BOTH the real evidence dir and the fallback under the apex dir
    are unwritable (the whole apex dir is root-owned, chmod 0o500 to this
    operator), `default_spawn` must still not raise -- it degrades all the
    way to an un-redirected Popen and records why."""
    scope_dir = tmp_path / "a.com"
    scope_dir.mkdir()
    (scope_dir / "evidence").mkdir()
    os.chmod(scope_dir / "evidence", 0o500)
    os.chmod(scope_dir, 0o500)
    try:
        argv = _runner_argv(scope_dir)
        proc = S.default_spawn(argv)  # must not raise
        try:
            proc.wait(timeout=5)
            assert proc.tool_log_path is None
            assert proc.log_setup_error is not None
            assert "evidence" in proc.log_setup_error or "fallback" in proc.log_setup_error
        finally:
            try:
                proc.wait(timeout=5)
            except Exception:
                pass
    finally:
        os.chmod(scope_dir, 0o700)
        os.chmod(scope_dir / "evidence", 0o700)


def test_popen_failure_raises_spawn_failure_which_is_an_oserror(tmp_path):
    argv = ["/no/such/binary/at/all", "--x"]
    with pytest.raises(S.SpawnFailure):
        S.default_spawn(argv)
    # SpawnFailure must be catchable by a plain `except OSError` too.
    with pytest.raises(OSError):
        S.default_spawn(argv)
