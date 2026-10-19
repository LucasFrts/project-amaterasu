"""The strix container-agent subprocess must be bounded by a wall-clock timeout
so a mis/unconfigured or stuck strix can't hang the whole run. `_communicate_bounded`
is the testable core (no docker/bridge)."""
import subprocess

from amaterasu.arsenal.runner import _communicate_bounded


class _FakeProc:
    def __init__(self, out="", err="", rc=0, raise_timeout=False):
        self._out, self._err, self.returncode = out, err, rc
        self._raise_timeout = raise_timeout
        self.killed = False
        self._calls = 0

    def communicate(self, timeout=None):
        self._calls += 1
        if self._raise_timeout and self._calls == 1:
            raise subprocess.TimeoutExpired(cmd="strix", timeout=timeout)
        return self._out, self._err

    def kill(self):
        self.killed = True


def test_communicate_bounded_normal():
    p = _FakeProc(out="OK", err="e", rc=0)
    assert _communicate_bounded(p, 5) == (0, "OK", "e")
    assert p.killed is False


def test_communicate_bounded_times_out_kills_and_returns_124():
    p = _FakeProc(raise_timeout=True)
    rc, out, err = _communicate_bounded(p, 5)
    assert rc == 124
    assert "timeout" in err.lower()
    assert p.killed is True
