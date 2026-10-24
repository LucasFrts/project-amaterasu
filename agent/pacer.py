"""The cross-cutting rate ceiling (request-corpus-pipeline plan, Task 2).

Spec §9: there is no shared pacer today — `send_fn`, `arsenal/runner.py` and
nuclei's own `-rl` pace independently, while the corpus pipeline multiplies
request volume. `Pacer` is the single place that bounds total in-flight
volume per destination host AND per apex, so no stage (probe, battery,
harvest) can blow through the ban anti-goal just because it paces itself.

Implemented as a monotonic token bucket: one bucket per host, one shared
bucket for the whole apex. `acquire(host)` consults both and sleeps only as
long as the slower of the two requires — never a busy loop, always via the
injected `sleep_fn`. `clock`/`sleep_fn` are injectable so tests never sleep
for real.

Burst capacity is asymmetric by design: each per-host bucket caps at 1.0
token (no single host may burst — its own `rps` is a strict minimum
interval), while the shared apex bucket caps at `per_apex_rps` tokens (one
second's worth of aggregate burst across every host) so a host that has
been throttled by its OWN ceiling doesn't leave the apex ceiling looking
artificially tight to the next, unrelated host.
"""

from __future__ import annotations

import time
from typing import Callable


class _TokenBucket:
    """A single monotonic token bucket. `rps` tokens refill per second, up to
    `capacity` tokens banked (the burst allowance)."""

    def __init__(self, rps: float, *, capacity: float, clock: Callable[[], float]):
        self.rps = rps
        self.capacity = capacity
        self._clock = clock
        self._tokens = capacity
        self._last = clock()

    def wait_time(self) -> float:
        """Seconds until a token is available for the next acquire, without
        consuming one (so `Pacer.acquire` can take the max across buckets
        before actually advancing any of them)."""
        now = self._clock()
        elapsed = max(0.0, now - self._last)
        tokens = min(self.capacity, self._tokens + elapsed * self.rps)
        if tokens >= 1.0:
            return 0.0
        missing = 1.0 - tokens
        return missing / self.rps if self.rps > 0 else float("inf")

    def consume(self) -> None:
        """Refill up to the current clock reading (which already reflects
        any wait the caller performed via `sleep_fn`) and spend one token."""
        now = self._clock()
        elapsed = max(0.0, now - self._last)
        self._tokens = min(self.capacity, self._tokens + elapsed * self.rps)
        self._tokens = max(0.0, self._tokens - 1.0)
        self._last = now


class Pacer:
    """Cross-cutting rate ceiling: bounds requests per destination host and
    requests per apex (the sum across every host). Every new stage that
    sends traffic (probe_corpus, the battery executor, harvest tooling)
    should route through one shared `Pacer` instance for a run."""

    def __init__(
        self,
        *,
        per_host_rps: float,
        per_apex_rps: float,
        clock: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], None] = time.sleep,
    ):
        self.per_host_rps = per_host_rps
        self.per_apex_rps = per_apex_rps
        self._clock = clock
        self._sleep_fn = sleep_fn
        self._host_buckets: dict[str, _TokenBucket] = {}
        self._apex_bucket = _TokenBucket(per_apex_rps, capacity=max(1.0, per_apex_rps), clock=clock)
        self._acquired = 0
        self._total_wait_s = 0.0
        self._per_host: dict[str, int] = {}

    def _host_bucket(self, host: str) -> _TokenBucket:
        bucket = self._host_buckets.get(host)
        if bucket is None:
            bucket = _TokenBucket(self.per_host_rps, capacity=1.0, clock=self._clock)
            self._host_buckets[host] = bucket
        return bucket

    def acquire(self, host: str) -> float:
        """Block (via `sleep_fn`) until a token is available for `host`
        under BOTH the per-host and per-apex ceilings, then spend one token
        from each. Returns the number of seconds waited (0.0 when
        immediate). A saturated host never blocks a different host — only
        that host's own bucket and the shared apex bucket are consulted."""
        host_bucket = self._host_bucket(host)
        wait = max(host_bucket.wait_time(), self._apex_bucket.wait_time())
        if wait > 0.0:
            self._sleep_fn(wait)
        host_bucket.consume()
        self._apex_bucket.consume()
        self._acquired += 1
        self._total_wait_s += wait
        self._per_host[host] = self._per_host.get(host, 0) + 1
        return wait

    def wrap(self, send_fn: Callable) -> Callable:
        """Return a `send_fn` of the same signature that paces by
        destination host before delegating to the inner `send_fn`. The
        inner function's return value and exceptions both pass through
        unchanged — pacing never swallows a failure."""

        def paced_send_fn(host, *args, **kwargs):
            self.acquire(host)
            return send_fn(host, *args, **kwargs)

        return paced_send_fn

    def stats(self) -> dict:
        """Snapshot of pacing activity so far: total acquires, total time
        spent waiting (seconds), and acquires per host."""
        return {
            "acquired": self._acquired,
            "total_wait_s": self._total_wait_s,
            "per_host": dict(self._per_host),
        }
