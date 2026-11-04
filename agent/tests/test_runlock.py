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


def test_write_records_a_start_identity_for_a_real_pid(tmp_path):
    """F13/the runlock pid-liveness residual (Stage 5 correction round):
    the lock must carry enough identity to tell 'my orchestrator' from
    'some later process that happens to have inherited this pid' --
    signal-0 liveness alone cannot. `write` records the real process's
    `/proc/<pid>/stat` start-time (own pid always resolves on Linux)."""
    RL.write(tmp_path)
    assert RL._proc_start_ticks(os.getpid()) is not None


def test_is_running_false_when_pid_was_recycled_by_an_unrelated_process(tmp_path, monkeypatch):
    """The scenario the task calls out explicitly: a crashed run's pid gets
    reused by a later, unrelated process. Signal-0 alone reads this as
    alive either way. The recorded start-time identity must not."""
    monkeypatch.setattr(RL, "_proc_start_ticks", lambda pid: 1000)
    RL.write(tmp_path, pid=999)
    # The pid now belongs to a different process with a different start time.
    monkeypatch.setattr(RL, "_proc_start_ticks", lambda pid: 2000)
    assert RL.is_running(tmp_path, alive_fn=lambda pid: True) is False


def test_is_running_true_when_recorded_start_matches_the_live_process(tmp_path, monkeypatch):
    monkeypatch.setattr(RL, "_proc_start_ticks", lambda pid: 1000)
    RL.write(tmp_path, pid=999)
    assert RL.is_running(tmp_path, alive_fn=lambda pid: True) is True


def test_is_running_falls_back_to_signal_check_when_start_time_unknown(tmp_path, monkeypatch):
    """A non-Linux host (or any pid whose /proc entry cannot be read) has
    no start-time identity available -- must degrade to the old signal-0
    behavior, never to a false refusal."""
    monkeypatch.setattr(RL, "_proc_start_ticks", lambda pid: None)
    RL.write(tmp_path, pid=999)
    assert RL.is_running(tmp_path, alive_fn=lambda pid: True) is True
    assert RL.is_running(tmp_path, alive_fn=lambda pid: False) is False


# ---------------------------------------------------------------------------
# acquire() -- the atomic check-and-write (F13/F6: the old `is_running()`
# check and the later `write()` were two separate operations with a race
# window between them where a second caller could pass the same check and
# clobber the first writer's lock).
# ---------------------------------------------------------------------------

def test_acquire_succeeds_on_an_unheld_lock(tmp_path):
    assert RL.acquire(tmp_path, pid=111) is True
    assert RL.read(tmp_path) == 111


def test_acquire_refuses_when_already_held_by_a_live_process(tmp_path):
    assert RL.acquire(tmp_path, pid=111, alive_fn=lambda pid: True) is True
    assert RL.acquire(tmp_path, pid=222, alive_fn=lambda pid: True) is False
    # The loser must not have clobbered the survivor's lock.
    assert RL.read(tmp_path) == 111


def test_acquire_steals_a_lock_whose_holder_is_dead(tmp_path):
    assert RL.acquire(tmp_path, pid=111, alive_fn=lambda pid: False) is True
    assert RL.acquire(tmp_path, pid=222, alive_fn=lambda pid: False) is True
    assert RL.read(tmp_path) == 222


def test_acquire_never_raises_on_the_create_race_it_cannot_win(tmp_path, monkeypatch):
    """If the stale lock is stolen out from under `acquire` between its own
    unlink and its retry create (an even narrower, second-order race),
    `acquire` must refuse cleanly rather than raise -- never a 50/50 crash
    on the least likely branch of the exact function built to avoid one."""
    real_open = os.open
    calls = {"n": 0}

    def flaky_open(path, flags, *a, **kw):
        calls["n"] += 1
        if calls["n"] >= 2:
            raise FileExistsError()
        return real_open(path, flags, *a, **kw)

    monkeypatch.setattr(os, "open", flaky_open)
    assert RL.acquire(tmp_path, pid=111, alive_fn=lambda pid: False) is True
    # First create succeeds; a second acquire() call triggers an unlink +
    # retry create, and the retry is the one rigged to raise.
    assert RL.acquire(tmp_path, pid=222, alive_fn=lambda pid: False) is False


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
