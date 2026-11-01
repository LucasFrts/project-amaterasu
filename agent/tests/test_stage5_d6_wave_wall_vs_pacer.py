"""D6 (Stage-5 correction round, docs/superpowers/plans/2026-10-31-stage5-
correction-round.md): the recon wave wall must not outlive the pacer waits
it is supposed to bound. Before this fix, `wave.run_wave`'s
`shutdown(wait=False, cancel_futures=True)` abandoned a worker already
parked inside `Pacer.acquire_many`'s `sleep_fn` -- the worker woke up AFTER
the wave gave up and launched the real tool anyway: unaccounted (its slot
reads None, same as any other abandoned lead) and outside the phase that
reserved the budget.

These tests prove the fix at the one level that matters: the real tool
(`runner_fn`) must NEVER be invoked when honoring the pacer reservation
would require sleeping past the wave's own wall-clock deadline. They assert
the measured BOUND (was the tool ever actually launched? did the call return
inside the wall instead of sleeping past it?), not merely that a `deadline`
kwarg exists."""
from __future__ import annotations

import time

from amaterasu.agent import config as config_mod
from amaterasu.agent.pacer import Pacer
from amaterasu.agent.recon_dispatch import (
    dispatch_content_discovery_stages, harvest_requests)


class _Res:
    def __init__(self, stdout=""):
        self.stdout = stdout


class _AllowAll:
    def allows(self, url):
        return True


def test_katana_never_launches_after_the_wave_wall_when_pacer_is_saturated(tmp_path, monkeypatch):
    """F2's exact scenario: a pacer whose per-host bucket is already so far
    behind that honoring ARCHIVE_CRAWL_REQUEST_BUDGET_PER_HOST would need to
    sleep far longer than the wave's own wall. The katana dispatch must be
    SKIPPED (never reach runner_fn for katana), not launched late."""
    monkeypatch.setattr(config_mod, "RECON_DISPATCH_WAVE_WALL_S", 0.05)
    import amaterasu.agent.recon_dispatch as rd_mod
    monkeypatch.setattr(rd_mod, "RECON_DISPATCH_WAVE_WALL_S", 0.05)

    # per_host_rps so tiny that ARCHIVE_CRAWL_REQUEST_BUDGET_PER_HOST(360)
    # tokens need far longer than the 0.05s wall to become available.
    pacer = Pacer(per_host_rps=0.001, per_apex_rps=1000.0)

    katana_launched = []

    def runner_fn(tool, target, **kwargs):
        if tool == "katana":
            katana_launched.append(time.monotonic())
        return _Res(stdout="")

    t0 = time.monotonic()
    harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                      runner_fn=runner_fn, capture_rows=None, pacer=pacer)
    elapsed = time.monotonic() - t0

    assert katana_launched == [], (
        "katana was launched even though honoring the pacer reservation "
        "would have required sleeping past the wave's own wall")
    assert elapsed < 5.0, f"the call blocked for {elapsed:.1f}s -- it slept past the wall anyway"


def test_gobuster_never_launches_after_the_wave_wall_when_pacer_is_saturated(monkeypatch):
    """Same property for D5's new content-discovery pacing."""
    import amaterasu.agent.recon_dispatch as rd_mod
    monkeypatch.setattr(rd_mod, "RECON_DISPATCH_WAVE_WALL_S", 0.05)

    pacer = Pacer(per_host_rps=0.001, per_apex_rps=1000.0)
    stages = [{"tool": "gobuster", "host": "a.example.com", "reason": "r"}]
    launched = []

    def runner_fn(tool, target, **kwargs):
        launched.append(time.monotonic())
        return _Res("")

    t0 = time.monotonic()
    dispatch_content_discovery_stages(
        stages, gate=_AllowAll(), runner_fn=runner_fn,
        content_discovery_enabled=True, pacer=pacer)
    elapsed = time.monotonic() - t0

    assert launched == [], (
        "gobuster was launched even though the pacer reservation needed "
        "to sleep past the wave's own wall")
    assert elapsed < 5.0, f"the call blocked for {elapsed:.1f}s -- it slept past the wall anyway"


def test_a_healthy_pacer_still_lets_the_dispatch_through_inside_the_wall():
    """Acceptance: the deadline must not be so aggressive that an ordinary,
    well-within-budget dispatch gets skipped too -- only a reservation that
    would genuinely overrun the wall is refused."""
    pacer = Pacer(per_host_rps=1_000_000, per_apex_rps=1_000_000)
    stages = [{"tool": "gobuster", "host": "a.example.com", "reason": "r"}]
    launched = []

    def runner_fn(tool, target, **kwargs):
        launched.append(tool)
        return _Res("/admin\n")

    dispatch_content_discovery_stages(
        stages, gate=_AllowAll(), runner_fn=runner_fn,
        content_discovery_enabled=True, pacer=pacer)
    assert launched == ["gobuster"]


class _SpyPacer:
    """Records every acquire/acquire_many call's `deadline` kwarg -- a
    cheap, hang-safe regression guard for D6 that doesn't depend on real
    wall-clock sleeping (unlike the saturated-pacer tests above, which prove
    the behavior end to end but must use a real clock to do it)."""

    def __init__(self):
        self.calls: list[tuple[str, str, float | None]] = []

    def acquire(self, host, *, deadline=None):
        self.calls.append(("acquire", host, deadline))
        return 0.0

    def acquire_many(self, host, n, *, deadline=None):
        self.calls.append(("acquire_many", host, deadline))
        return 0.0


def test_every_pacer_call_in_harvest_requests_passes_a_deadline(tmp_path):
    spy = _SpyPacer()

    def runner_fn(tool, target, **kwargs):
        if tool == "gau":
            return _Res(stdout="https://example.com/a?x=1\n")
        return _Res(stdout="")

    harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                      runner_fn=runner_fn, capture_rows=None, fuzz_ok=True, pacer=spy)
    assert spy.calls, "no pacer call recorded"
    for kind, host, deadline in spy.calls:
        assert deadline is not None, (
            f"{kind}({host!r}) was called with no deadline -- its sleep could "
            f"outlive the wave that reserved it (D6)")


def test_every_pacer_call_in_content_discovery_dispatch_passes_a_deadline():
    spy = _SpyPacer()
    stages = [{"tool": "gobuster", "host": "a.example.com", "reason": "r"},
              {"tool": "dirsearch", "host": "b.example.com", "reason": "r"}]

    def runner_fn(tool, target, **kwargs):
        return _Res("")

    dispatch_content_discovery_stages(
        stages, gate=_AllowAll(), runner_fn=runner_fn,
        content_discovery_enabled=True, pacer=spy)
    assert spy.calls, "no pacer call recorded"
    for kind, host, deadline in spy.calls:
        assert deadline is not None
