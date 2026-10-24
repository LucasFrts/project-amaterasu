"""Tests for agent/pacer.py — the cross-cutting rate ceiling (Task 2 of the
request-corpus-pipeline plan). No test sleeps for real: clock/sleep_fn are a
local deterministic fake."""

import pytest

from amaterasu.agent.pacer import Pacer


class FakeClockSleep:
    """Deterministic clock/sleep pair: sleep(n) advances now by n."""

    def __init__(self):
        self.now_s = 0.0

    def now(self) -> float:
        return self.now_s

    def sleep(self, n: float) -> None:
        self.now_s += n


@pytest.fixture
def fake():
    return FakeClockSleep()


def test_acquire_is_immediate_under_the_limit(fake):
    p = Pacer(per_host_rps=2.0, per_apex_rps=8.0, clock=fake.now, sleep_fn=fake.sleep)
    assert p.acquire("h") == 0.0


def test_second_immediate_request_to_same_host_waits(fake):
    p = Pacer(per_host_rps=2.0, per_apex_rps=8.0, clock=fake.now, sleep_fn=fake.sleep)
    p.acquire("h")
    assert p.acquire("h") > 0.0


def test_other_host_not_blocked_by_a_saturated_host(fake):
    p = Pacer(per_host_rps=1.0, per_apex_rps=8.0, clock=fake.now, sleep_fn=fake.sleep)
    p.acquire("a")
    p.acquire("a")
    assert p.acquire("b") == 0.0


def test_apex_ceiling_bounds_the_sum_across_hosts(fake):
    p = Pacer(per_host_rps=99.0, per_apex_rps=2.0, clock=fake.now, sleep_fn=fake.sleep)
    p.acquire("a")
    p.acquire("b")
    assert p.acquire("c") > 0.0


def test_wrap_paces_by_destination_and_passes_the_response_through(fake):
    p = Pacer(per_host_rps=2.0, per_apex_rps=8.0, clock=fake.now, sleep_fn=fake.sleep)

    def inner_send_fn(host, *args, **kwargs):
        return {"status": 200, "host": host}

    wrapped = p.wrap(inner_send_fn)
    result = wrapped("h", "GET", "/path")
    assert result == {"status": 200, "host": "h"}
    assert p.stats()["acquired"] == 1


def test_a_dead_host_does_not_stall_other_hosts(fake):
    p = Pacer(per_host_rps=2.0, per_apex_rps=8.0, clock=fake.now, sleep_fn=fake.sleep)

    def inner_send_fn(host, *args, **kwargs):
        if host == "dead":
            raise TimeoutError("dead host never responds")
        return "ok"

    wrapped = p.wrap(inner_send_fn)
    with pytest.raises(TimeoutError):
        wrapped("dead")
    assert wrapped("live") == "ok"


def test_wrap_does_not_swallow_inner_exceptions(fake):
    p = Pacer(per_host_rps=2.0, per_apex_rps=8.0, clock=fake.now, sleep_fn=fake.sleep)

    def inner_send_fn(host, *args, **kwargs):
        raise ValueError("boom")

    wrapped = p.wrap(inner_send_fn)
    with pytest.raises(ValueError):
        wrapped("h")


def test_stats_reports_acquired_total_wait_and_per_host(fake):
    p = Pacer(per_host_rps=1.0, per_apex_rps=8.0, clock=fake.now, sleep_fn=fake.sleep)
    p.acquire("a")
    p.acquire("a")  # second one waits
    stats = p.stats()
    assert stats["acquired"] == 2
    assert stats["total_wait_s"] > 0.0
    assert stats["per_host"] == {"a": 2}


def test_acquire_returns_seconds_waited_not_a_boolean(fake):
    p = Pacer(per_host_rps=1.0, per_apex_rps=8.0, clock=fake.now, sleep_fn=fake.sleep)
    p.acquire("h")
    waited = p.acquire("h")
    assert waited == pytest.approx(1.0, rel=0.05)


def test_sleep_fn_is_used_not_a_busy_loop(fake):
    p = Pacer(per_host_rps=1.0, per_apex_rps=8.0, clock=fake.now, sleep_fn=fake.sleep)
    p.acquire("h")
    before = fake.now_s
    p.acquire("h")
    # fake.sleep() is the only thing that advances fake.now_s, so if the
    # clock moved, sleep_fn (not a busy loop against real time) was used.
    assert fake.now_s > before
