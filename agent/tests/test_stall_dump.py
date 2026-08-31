"""A hunt can wedge with every thread parked and no traceback available: py-spy
needs ptrace privileges the operator may not have, so a stalled run has to be
killed blind and the cause is lost. `enable_stall_dump` arms SIGUSR1 to print all
thread stacks, making a live stall self-report instead."""
from __future__ import annotations

import signal

from amaterasu.agent.orchestrator import enable_stall_dump


def test_dump_does_not_kill_the_run_it_diagnoses(monkeypatch):
    calls = {}

    def fake_register(sig, file=None, all_threads=True, chain=False):
        calls["sig"], calls["all_threads"], calls["chain"] = sig, all_threads, chain

    monkeypatch.setattr("faulthandler.register", fake_register)
    monkeypatch.setattr("faulthandler.enable", lambda *a, **k: calls.setdefault("enabled", True))
    assert enable_stall_dump() is True
    assert calls["sig"] == signal.SIGUSR1
    assert calls["all_threads"] is True
    # chain=True would run SIGUSR1's default disposition after the dump, which
    # terminates the very run being diagnosed (observed live: a hunt died with
    # "Signals.SIGUSR1" seconds after the dump printed).
    assert calls["chain"] is False
    assert calls["enabled"] is True


def test_never_raises_when_the_platform_lacks_sigusr1(monkeypatch):
    # Telemetry/debug aids may never be the reason a hunt fails to start.
    def boom(*a, **k):
        raise RuntimeError("no SIGUSR1 here")

    monkeypatch.setattr("faulthandler.register", boom)
    assert enable_stall_dump() is False
