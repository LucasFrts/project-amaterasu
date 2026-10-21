"""The strix container-agent subprocess must be bounded by a wall-clock timeout
so a mis/unconfigured or stuck strix can't hang the whole run. `_communicate_bounded`
is the testable core (no docker/bridge)."""
import subprocess

from amaterasu.arsenal.runner import _communicate_bounded, _communicate_bounded_info


class _FakeProc:
    """`timeouts` = how many leading communicate() calls raise TimeoutExpired.
    Each call is recorded in `calls` so the SIGTERM -> grace -> SIGKILL order is
    observable."""

    def __init__(self, out="", err="", rc=0, timeouts=0):
        self._out, self._err, self.returncode = out, err, rc
        self._timeouts = timeouts
        self.calls: list[str] = []

    def communicate(self, timeout=None):
        self.calls.append(f"communicate:{timeout}")
        if self._timeouts > 0:
            self._timeouts -= 1
            raise subprocess.TimeoutExpired(cmd="strix", timeout=timeout)
        return self._out, self._err

    def terminate(self):
        self.calls.append("terminate")

    def kill(self):
        self.calls.append("kill")

    @property
    def killed(self):
        return "kill" in self.calls


def test_communicate_bounded_normal():
    p = _FakeProc(out="OK", err="e", rc=0)
    assert _communicate_bounded(p, 5) == (0, "OK", "e")
    assert p.killed is False and "terminate" not in p.calls


def test_communicate_bounded_graceful_sigterm_exit_skips_sigkill():
    # first wait times out; SIGTERM lets strix exit within the grace window.
    p = _FakeProc(timeouts=1)
    info_rc, out, err, info = _communicate_bounded_info(p, 5, grace_s=2)
    assert info_rc == 124
    assert "timeout" in err.lower()
    assert info == {"timed_out": True, "graceful": True}
    assert p.calls == ["communicate:5", "terminate", "communicate:2"]
    assert p.killed is False


def test_communicate_bounded_sigterm_ignored_escalates_to_sigkill():
    # SIGTERM window also times out -> SIGKILL, bounded final reap.
    p = _FakeProc(timeouts=2)
    rc, _out, err, info = _communicate_bounded_info(p, 5, grace_s=2)
    assert rc == 124
    assert info == {"timed_out": True, "graceful": False}
    assert p.calls == ["communicate:5", "terminate", "communicate:2", "kill",
                       "communicate:2"]
    assert "killed" in err.lower()


def test_communicate_bounded_times_out_returns_124_legacy_tuple():
    p = _FakeProc(timeouts=2)
    rc, out, err = _communicate_bounded(p, 5)
    assert rc == 124
    assert "timeout" in err.lower()
    assert p.killed is True


def test_communicate_bounded_info_reports_no_timeout():
    p = _FakeProc(out="OK", err="", rc=0)
    assert _communicate_bounded_info(p, 5) == (0, "OK", "", {"timed_out": False,
                                                              "graceful": None})
