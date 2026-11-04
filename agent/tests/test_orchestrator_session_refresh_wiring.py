import json
import os

from amaterasu.agent import orchestrator as O
from amaterasu.agent import copilot_control as ctl
from amaterasu.agent import runlock
from amaterasu.agent.provider import FakeProvider


def _events(apex_dir):
    p = apex_dir / "events.jsonl"
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]


def _run(tmp_path, phases, **kw):
    return O.run("t.com", in_scope=["t.com"], base=tmp_path,
                 provider=FakeProvider([]), runner_fn=lambda *a, **k: "",
                 query_fn=lambda t: [], phases=phases, **kw)


def test_run_calls_session_probe_when_session_given(tmp_path):
    calls = []
    _run(tmp_path, ["recon"], session={"name": "u", "origin_apex": "t.com"},
         session_refresh_probe_fn=lambda ctx: calls.append(ctx) or True,
         session_refresh_refresh_fn=lambda ctx: calls.append("refresh"))
    assert len(calls) == 1 and calls[0]["name"] == "u"


def test_run_without_session_skips_session_refresh(tmp_path):
    calls = []
    _run(tmp_path, ["recon"], session=None,
         session_refresh_probe_fn=lambda ctx: calls.append(ctx) or True,
         session_refresh_refresh_fn=lambda ctx: None)
    assert calls == []


def test_dead_token_emits_human_needed_and_holds_operator(tmp_path):
    apex = _run(tmp_path, ["recon"], session={"name": "u", "origin_apex": "t.com"},
                session_refresh_probe_fn=lambda ctx: False,
                session_refresh_refresh_fn=lambda ctx: None)
    types = [e["type"] for e in _events(apex.dir)]
    assert "human_needed" in types
    assert ctl.read_control(apex.dir)["holder"] == "operator"


def test_runlock_is_cleared_at_session_end(tmp_path):
    apex = _run(tmp_path, ["recon"])
    assert runlock.read(apex.dir) is None


def test_run_refuses_a_second_concurrent_orchestrator_on_the_same_apex(tmp_path):
    """C5/Task 1 belt-and-braces: the TUI's confirm-time `is_running` re-check
    (agent/tui/home/screen.py) is the only guard against two concurrent
    orchestrators on one apex IF `run()` itself has none -- any OTHER caller
    (a second TUI, a cron, a human running the CLI by hand) bypasses the TUI
    entirely. `runlock.write` previously overwrote an existing pidfile
    unconditionally, so a second `run()` against an apex a first `run()` is
    still holding the lock for must refuse outright (SystemExit), not
    silently clobber the lock and fire a second, interleaved set of attack
    traffic + state.json/events.jsonl writers."""
    import pytest

    apex_dir = tmp_path / "t.com"
    apex_dir.mkdir(parents=True)
    runlock.write(apex_dir, pid=os.getpid())  # a "live" run already holds this apex
    try:
        with pytest.raises(SystemExit):
            _run(tmp_path, ["recon"])
        # The refusal must not have clobbered the survivor's own lock.
        assert runlock.read(apex_dir) == os.getpid()
    finally:
        runlock.clear(apex_dir)


def test_run_claims_the_lock_atomically_not_via_check_then_write(tmp_path, monkeypatch):
    """F13 (Stage 5 correction round): `run()` must claim its runlock through
    the atomic `runlock.acquire` (os.open O_CREAT|O_EXCL), never through the
    old two-step `is_running()` check followed much later by a separate
    `write()` call -- that gap between check and write WAS the race (two
    orchestrators started inside the window both pass the check and both
    write, the second clobbering the first's pid). Rigging `runlock.write`
    to raise proves `run()`'s happy path never calls it at all."""
    def boom(*a, **k):
        raise AssertionError("run() must claim its lock via runlock.acquire, "
                              "not a separate runlock.write call")
    monkeypatch.setattr(runlock, "write", boom)
    apex = _run(tmp_path, ["recon"])
    assert runlock.read(apex.dir) is None  # cleared at session_end, never raised en route


def test_auth_hunt_wires_pause_gate_with_its_phase_label(tmp_path, monkeypatch):
    seen = []

    def rec(apex_dir, *, sleep_fn, emit_fn=None, **kw):
        seen.append(True)
        emit_fn("gate_probe")
    monkeypatch.setattr(O.copilot_control, "pause_wait", rec)
    apex = _run(tmp_path, ["auth_hunt"])
    assert seen
    assert any(e["type"] == "gate_probe" and e["phase"] == "auth_hunt"
               for e in _events(apex.dir))


def test_strix_exploit_wires_pause_gate_with_its_phase_label(tmp_path, monkeypatch):
    seen = []

    def rec(apex_dir, *, sleep_fn, emit_fn=None, **kw):
        seen.append(True)
        emit_fn("gate_probe")
    monkeypatch.setattr(O.copilot_control, "pause_wait", rec)
    apex = _run(tmp_path, ["strix_exploit"])
    assert seen
    assert any(e["type"] == "gate_probe" and e["phase"] == "strix_exploit"
               for e in _events(apex.dir))


def test_no_control_file_means_no_pause_events(tmp_path):
    # unattended=True: auth_hunt with no session now holds the operator
    # pause-gate by default (see test_orchestrator_auth_hunt.py); this test is
    # about the *generic* "nothing ever wrote a control file" no-op path, not
    # that specific gate, so it opts out of blocking on it.
    apex = _run(tmp_path, ["recon", "auth_hunt", "strix_exploit", "report"],
                unattended=True)
    assert not any(e["type"] in ("paused", "resumed") for e in _events(apex.dir))
