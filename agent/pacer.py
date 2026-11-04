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
for real (except the concurrency tests, which need a real clock to observe
real thread interleaving).

Burst capacity is asymmetric by design: each per-host bucket caps at 1.0
token (no single host may burst — its own `rps` is a strict minimum
interval), while the shared apex bucket caps at `per_apex_rps` tokens (one
second's worth of aggregate burst across every host) so a host that has
been throttled by its OWN ceiling doesn't leave the apex ceiling looking
artificially tight to the next, unrelated host.

Thread safety: `acquire()` is the single place every stage is meant to share
(the module docstring always said so, and `agent/replay.py`'s ThreadPoolExecutor
sweep + `agent/wave.py`'s HUNT_WAVE_WIDTH-wide hunt waves already send
concurrently). The wait computation and the token debit for both buckets
happen atomically under one lock — a reservation, not an after-the-fact
read — so N concurrent callers queue to N distinct slots instead of all
reading the same pre-consume state and firing together. The lock is held
only for that reservation, never across the actual `sleep_fn` call, so one
host sleeping never blocks a different host's acquire from being reserved
(only the brief bookkeeping is serialized, not the wait itself).

Host keys are normalized (case-folded, userinfo and a trailing dot stripped,
the scheme-default port dropped) so `Example.com`, `example.com:443` and
`example.com.` all share one bucket — the caller's own key must not be
trusted, since `Pacer` is what owns the ceiling.
"""

from __future__ import annotations

import threading
import time
from typing import Callable
from urllib.parse import urlsplit


def _normalize_host(host: str) -> str:
    """Fold host-key variants that are the same physical destination onto one
    bucket: case, userinfo (`user@host`), a trailing dot, and the scheme-default
    ports (:80, :443) that show up once a caller feeds a raw `netloc`."""
    h = (host or "").strip()
    if "@" in h:
        h = h.rsplit("@", 1)[-1]
    h = h.lower().rstrip(".")
    for default_port in (":443", ":80"):
        if h.endswith(default_port):
            h = h[: -len(default_port)]
            break
    return h


def _default_host_of(method, url, headers=None, body=None) -> str:
    """The repo-canonical destination for a `send_fn(method, url, headers,
    body)` call, for RATE-ceiling purposes: the URL's own host -- the real
    TCP destination every send lands on, regardless of what `Host:` header
    rides along in it.

    G1 (2026-10-31): this used to prefer a `Host:` header over the URL
    (by analogy to `scope_gate.py`'s `_HOSTHDR_RE`, which is right for
    SCOPE -- a Host-header SSRF/request-smuggling payload's real target IS
    the header value, and scope must audit it). But for a RATE ceiling the
    header is the wrong key: a host-header/xfh-reflect or cors/reflect-
    origin template sends many DIFFERENT header values to one real
    destination, and bucketing on the header fragmented that one
    destination's ceiling into one bucket per header value -- up to a 4x
    per-host overshoot before the shared apex bucket caught it. The TCP
    connection, and therefore the real wire load, always lands on the
    URL's own authority no matter what header the payload carries."""
    del headers, body  # kept in the signature for host_of= override compatibility
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


class _TokenBucket:
    """A single monotonic token bucket. `rps` tokens refill per second, up to
    `capacity` tokens banked (the burst allowance).

    `peek_wait()`/`commit()` split the old `wait_time()`/`consume()` pair so a
    caller can reserve a slot under a lock without having to actually sleep
    first: `commit(wait)` advances the bucket's bookkeeping exactly as if
    `wait` seconds had already elapsed and been spent, so the very next
    `peek_wait()` (possibly from a different thread, a microsecond later)
    sees this slot as taken rather than reading the same pre-sleep state.
    """

    def __init__(self, rps: float, *, capacity: float, clock: Callable[[], float]):
        self.rps = rps
        self.capacity = capacity
        self._clock = clock
        self._tokens = capacity
        self._last = clock()

    def peek_wait(self) -> float:
        """Seconds until a token would be available right now, without
        reserving one.

        `elapsed` is deliberately NOT floored at 0: `self._last` can be a
        point in the FUTURE, left there by a concurrent `commit()` that
        already reserved a later slot (see `commit`'s docstring). A floor
        here would discard that reservation — the next concurrent caller
        would read the same stale `_tokens` every other caller just read and
        compute the same wait, the thundering-herd bug this split exists to
        avoid (`Pacer.acquire`'s lock + reservation only works because this
        stays signed)."""
        now = self._clock()
        elapsed = now - self._last
        tokens = min(self.capacity, self._tokens + elapsed * self.rps)
        if tokens >= 1.0:
            return 0.0
        missing = 1.0 - tokens
        return missing / self.rps if self.rps > 0 else float("inf")

    def commit(self, wait: float) -> None:
        """Reserve the slot `wait` seconds from now: advance the bucket's
        state as though that much time had already passed and one token had
        already been spent at the end of it. Must be called under the
        owning `Pacer`'s lock, with `wait` the already-computed combined
        wait (so a slower sibling bucket's wait is honored here too — the
        actual send can't happen before the slower bucket allows it).

        Leaves `self._last` set to `now + wait`, which can be in the future
        relative to the next caller's `now` — that is the reservation, and
        `peek_wait`'s unfloored `elapsed` is what lets the next concurrent
        caller see it instead of re-reading pre-reservation state."""
        now = self._clock()
        elapsed = (now - self._last) + wait
        tokens = min(self.capacity, self._tokens + elapsed * self.rps)
        self._tokens = tokens - 1.0
        self._last = now + wait


class PacerDeadlineExceeded(RuntimeError):
    """Raised by `Pacer.acquire`/`acquire_many` when honoring the rate
    ceiling would require sleeping past the caller's `deadline` (D6,
    Stage-5 correction round).

    Before this existed, a wave-bounded dispatch (`agent/wave.py`'s
    `run_wave`, wall-clocked by e.g. `RECON_DISPATCH_WAVE_WALL_S`) could park
    a worker thread inside `acquire_many`'s `sleep_fn` for LONGER than the
    wave's own wall -- `run_wave` gives up on that future at the wall
    (`f.result(timeout=remaining)` raises `FuturesTimeout`, the slot reads
    None) and `shutdown(cancel_futures=True)` cancels only QUEUED futures, so
    the already-running, already-sleeping worker is abandoned rather than
    stopped. It wakes up anyway, AFTER the wave gave up, and launches the
    real tool -- unaccounted (the wave's own counters never see a non-None
    result for that slot) and outside the phase that reserved the budget.

    Raising here, BEFORE the sleep, instead of sleeping past the deadline and
    launching late, closes that gap: a dispatch that cannot be honored inside
    the caller's deadline is skipped (fail-closed), never launched late. A
    caller passes its own `deadline` (an absolute `clock()`-comparable
    timestamp, e.g. the wave's own `start + wall`) and the pacer either
    returns a bounded wait or raises -- it never sleeps longer than the
    caller said it was willing to wait."""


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
        self._lock = threading.Lock()
        self._host_buckets: dict[str, _TokenBucket] = {}
        self._apex_bucket = _TokenBucket(per_apex_rps, capacity=max(1.0, per_apex_rps), clock=clock)
        self._acquired = 0
        self._total_wait_s = 0.0
        self._per_host: dict[str, int] = {}

    def _host_bucket(self, host: str) -> _TokenBucket:
        # Caller must already hold self._lock.
        bucket = self._host_buckets.get(host)
        if bucket is None:
            bucket = _TokenBucket(self.per_host_rps, capacity=1.0, clock=self._clock)
            self._host_buckets[host] = bucket
        return bucket

    def acquire(self, host: str, *, deadline: float | None = None) -> float:
        """Block (via `sleep_fn`) until a token is available for `host`
        under BOTH the per-host and per-apex ceilings, then spend one token
        from each. Returns the number of seconds waited (0.0 when
        immediate). A saturated host never blocks a different host — only
        that host's own bucket and the shared apex bucket are consulted.

        `deadline` (D6, Stage-5 correction round): an absolute
        `clock()`-comparable timestamp the caller is not willing to sleep
        past (e.g. a wave's own wall-clock deadline). When honoring the
        ceiling would require sleeping past it, raises
        `PacerDeadlineExceeded` instead of sleeping — the caller must skip
        the dispatch, never launch it after its own deadline has passed.
        `None` (the default) preserves the unbounded-wait behavior every
        existing caller already relies on.

        Thread-safe: the wait computation and the reservation (debiting both
        buckets) happen atomically under one lock, so concurrent callers for
        the same host queue to distinct, increasing waits instead of all
        reading the same pre-consume state. The lock is released before the
        actual `sleep_fn` call, so one host's wait never blocks a different
        host's reservation."""
        host = _normalize_host(host)
        with self._lock:
            host_bucket = self._host_bucket(host)
            wait = max(host_bucket.peek_wait(), self._apex_bucket.peek_wait())
            host_bucket.commit(wait)
            self._apex_bucket.commit(wait)
            self._acquired += 1
            self._total_wait_s += wait
            self._per_host[host] = self._per_host.get(host, 0) + 1
        if deadline is not None and self._clock() + wait > deadline:
            raise PacerDeadlineExceeded(
                f"{host}: honoring the rate ceiling needs {wait:.3f}s more, "
                f"past the caller's deadline")
        if wait > 0.0:
            self._sleep_fn(wait)
        return wait

    def acquire_many(self, host: str, n: int, *, deadline: float | None = None) -> float:
        """Reserve `n` tokens for `host` (and the shared apex bucket)
        atomically under one lock, as if `acquire(host)` had been called `n`
        times in a row -- then sleep ONCE for however long the LAST of those
        n reservations needs (not the sum of all n waits: each successive
        `commit()` already measures its wait relative to `now`, not relative
        to the previous reservation, so only the final one is the real
        wall-clock delay before the whole batch is "ready").

        This is the fix for R1 (request-corpus-pipeline plan): a tool
        dispatch that will itself fire `n` requests once it starts (e.g. one
        `ffuf` process against a wordlist) must charge the pacer `n` tokens
        BEFORE it is launched, not the single token `acquire()` would give
        it -- otherwise the pacer's own telemetry (`stats()`) describes a
        2,500-request dispatch as one acquire, and the very next caller
        (another host's dispatch, a probe, a battery send) is not made to
        wait out the volume that dispatch is about to put on the wire.

        `n <= 0` is a no-op (returns 0.0, nothing is charged) -- a caller
        with a zero remaining budget for this host must not round up to a
        phantom charge.

        `deadline` (D6, Stage-5 correction round): same contract as
        `acquire`'s -- when the LAST reservation's wait would push past it,
        raises `PacerDeadlineExceeded` instead of sleeping. This is the
        exact gap F2 found: a dispatch charged via `acquire_many` could
        sleep for LONGER than its caller's own wave-wall deadline, then
        launch the real tool after the wave had already given up on it."""
        n = int(n)
        if n <= 0:
            return 0.0
        host = _normalize_host(host)
        wait = 0.0
        with self._lock:
            host_bucket = self._host_bucket(host)
            for _ in range(n):
                wait = max(host_bucket.peek_wait(), self._apex_bucket.peek_wait())
                host_bucket.commit(wait)
                self._apex_bucket.commit(wait)
            self._acquired += n
            self._total_wait_s += wait
            self._per_host[host] = self._per_host.get(host, 0) + n
        if deadline is not None and self._clock() + wait > deadline:
            raise PacerDeadlineExceeded(
                f"{host}: honoring the rate ceiling for {n} tokens needs "
                f"{wait:.3f}s more, past the caller's deadline")
        if wait > 0.0:
            self._sleep_fn(wait)
        return wait

    def wrap(self, send_fn: Callable, *, host_of: Callable[..., str] | None = None) -> Callable:
        """Return a `send_fn` of the repo-canonical `(method, url, headers,
        body)` shape (the one `agent/replay.py`'s `build_send_fn` and
        `agent/battery/executor.py` both use) that paces by DESTINATION HOST
        — not by the first positional argument — before delegating to the
        inner `send_fn`. The destination is the URL's own host (G1: never a
        `Host:` header — see `_default_host_of`'s docstring for why rate and
        scope want different keys here); pass `host_of=` to override
        extraction for a differently-shaped sender. The inner function's
        return value and exceptions both pass through unchanged — pacing
        never swallows a failure."""
        extractor = host_of or _default_host_of

        def paced_send_fn(method, url, headers=None, body=None, *args, **kwargs):
            host = extractor(method, url, headers, body)
            self.acquire(host)
            return send_fn(method, url, headers, body, *args, **kwargs)

        return paced_send_fn

    def stats(self) -> dict:
        """Snapshot of pacing activity so far: total acquires, total time
        spent waiting (seconds), and acquires per (normalized) host."""
        return {
            "acquired": self._acquired,
            "total_wait_s": self._total_wait_s,
            "per_host": dict(self._per_host),
        }
