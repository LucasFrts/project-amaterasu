"""Tests for agent/pacer.py — the cross-cutting rate ceiling (Task 2 of the
request-corpus-pipeline plan). Single-threaded tests use a local
deterministic fake clock/sleep (no real sleeping). The concurrency tests
need real thread interleaving to prove the lock/reservation holds, so they
use the real clock/sleep at a high enough rps that the asserted spans stay
small (well under a second)."""

import threading
import time

import pytest

from amaterasu.agent.pacer import Pacer, _normalize_host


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


def test_stats_reports_acquired_total_wait_and_per_host(fake):
    p = Pacer(per_host_rps=1.0, per_apex_rps=8.0, clock=fake.now, sleep_fn=fake.sleep)
    p.acquire("a")
    p.acquire("a")  # second one waits
    stats = p.stats()
    assert stats["acquired"] == 2
    assert stats["total_wait_s"] > 0.0
    assert stats["per_host"] == {"a": 2}


# --- R1: acquire_many charges N tokens for one dispatch, not one ----------
# request-corpus-pipeline's ffuf harvest previously took ONE pacer token
# per tool DISPATCH (a whole wordlist-sized process), not per request the
# process would actually fire -- `stats()["total_wait_s"]`/`per_host` then
# described a 2,500-word ffuf run as a single acquire. acquire_many(host, n)
# is the fix: it charges n tokens atomically, as if n sequential acquire()
# calls had happened, so a caller dispatching one process that will make n
# requests can pre-charge the real expected volume up front.

def test_acquire_many_charges_n_not_one(fake):
    p = Pacer(per_host_rps=2.0, per_apex_rps=80.0, clock=fake.now, sleep_fn=fake.sleep)
    p.acquire_many("h", 10)
    stats = p.stats()
    assert stats["acquired"] == 10
    assert stats["per_host"] == {"h": 10}


def test_acquire_many_waits_as_long_as_n_sequential_acquires(fake):
    # Two pacers under the same fake clock/sleep, started from the same
    # state: one is charged via 10 individual acquire() calls, the other via
    # one acquire_many(host, 10) call. Both must end up waiting the same
    # total amount -- acquire_many is a faithful batched equivalent, not a
    # cheaper approximation.
    one_by_one = Pacer(per_host_rps=2.0, per_apex_rps=80.0, clock=fake.now, sleep_fn=fake.sleep)
    waited_individually = 0.0
    for _ in range(10):
        waited_individually += one_by_one.acquire("h")

    fake2 = FakeClockSleep()
    batched = Pacer(per_host_rps=2.0, per_apex_rps=80.0, clock=fake2.now, sleep_fn=fake2.sleep)
    waited_batched = batched.acquire_many("h", 10)
    assert waited_batched == pytest.approx(waited_individually, rel=0.01)


def test_acquire_many_of_zero_or_negative_is_a_no_op(fake):
    p = Pacer(per_host_rps=2.0, per_apex_rps=8.0, clock=fake.now, sleep_fn=fake.sleep)
    assert p.acquire_many("h", 0) == 0.0
    assert p.acquire_many("h", -5) == 0.0
    assert p.stats()["acquired"] == 0


def test_acquire_many_bounds_wall_clock_for_a_large_n():
    # The property R1's acceptance criterion needs: N requests charged
    # against a per_host_rps ceiling must take at least (N-1)/rps real time
    # to clear -- i.e. the ceiling actually binds the aggregate, it doesn't
    # let a single dispatch's whole volume through at once.
    fake = FakeClockSleep()
    p = Pacer(per_host_rps=2.0, per_apex_rps=200.0, clock=fake.now, sleep_fn=fake.sleep)
    n = 200
    waited = p.acquire_many("h", n)
    assert waited == pytest.approx((n - 1) / 2.0, rel=0.02)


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


# --- Finding 6: host-key normalization -------------------------------------
# Without normalization inside Pacer, case/port/userinfo/trailing-dot
# variants of ONE physical host each get their own full-rate bucket, which
# is exactly the fragmentation agent/corpus_probe.py's unnormalized
# urlparse(url).netloc feeds in.

def test_normalize_host_folds_case_port_userinfo_and_trailing_dot():
    assert _normalize_host("Example.com") == "example.com"
    assert _normalize_host("EXAMPLE.COM") == "example.com"
    assert _normalize_host("example.com:443") == "example.com"
    assert _normalize_host("example.com:80") == "example.com"
    assert _normalize_host("user:pass@example.com") == "example.com"
    assert _normalize_host("example.com.") == "example.com"
    assert _normalize_host(" example.com") == "example.com"


def test_acquire_shares_one_bucket_across_host_key_variants(fake):
    # Without the Finding-6 fix each of these acquires lands in its own
    # bucket and every one of them returns 0.0 (no pacing at all for one
    # physical host under a 2 rps ceiling) -- this test fails the moment
    # normalization is removed.
    p = Pacer(per_host_rps=2.0, per_apex_rps=99.0, clock=fake.now, sleep_fn=fake.sleep)
    variants = [
        "example.com",
        "Example.com",
        "EXAMPLE.COM",
        "example.com:443",
        "user@example.com",
        "example.com.",
        " example.com",
    ]
    waits = [p.acquire(v) for v in variants]
    assert sum(1 for w in waits if w > 0.0) >= len(variants) - 1
    assert p.stats()["per_host"] == {"example.com": len(variants)}


# --- Findings 1/3/5/8: wrap() must key on the destination host, not on the
# first positional argument. Every real send_fn in this repo is
# send_fn(method, url, headers, body) -- so a host-first fake like the old
# `inner_send_fn(host, *args, **kwargs)` pins the bug instead of catching it.
# These tests use that real shape.

def test_wrap_paces_by_url_host_not_by_http_method(fake):
    p = Pacer(per_host_rps=1.0, per_apex_rps=99.0, clock=fake.now, sleep_fn=fake.sleep)

    def real_send_fn(method, url, headers, body):
        return {"status": 200, "method": method, "url": url}

    wrapped = p.wrap(real_send_fn)

    # Three DIFFERENT hosts, same method: under the old positional-arg bug
    # these all shared one "GET" bucket and the third would have had to
    # wait. With correct host-keying none of them should collide.
    r1 = wrapped("GET", "https://a.example.com/x", {}, None)
    r2 = wrapped("GET", "https://b.example.com/x", {}, None)
    r3 = wrapped("GET", "https://c.example.com/x", {}, None)
    assert [r1["url"], r2["url"], r3["url"]] == [
        "https://a.example.com/x",
        "https://b.example.com/x",
        "https://c.example.com/x",
    ]
    assert p.stats()["total_wait_s"] == 0.0

    # Two different METHODS to the SAME host: under the old bug these land
    # in different buckets ("GET" vs "POST") and never pace each other --
    # here the second call to the same host must wait.
    wrapped("GET", "https://d.example.com/x", {}, None)
    before = fake.now_s
    wrapped("POST", "https://d.example.com/x", {}, None)
    assert fake.now_s > before


def test_wrap_stats_per_host_holds_hostnames_not_methods(fake):
    p = Pacer(per_host_rps=2.0, per_apex_rps=99.0, clock=fake.now, sleep_fn=fake.sleep)

    def real_send_fn(method, url, headers, body):
        return {"status": 200}

    wrapped = p.wrap(real_send_fn)
    wrapped("GET", "https://a.example.com/x", {}, None)
    wrapped("POST", "https://a.example.com/y", {}, None)
    wrapped("GET", "https://b.example.com/z", {}, None)

    per_host = p.stats()["per_host"]
    assert per_host == {"a.example.com": 2, "b.example.com": 1}
    assert "GET" not in per_host and "POST" not in per_host


# --- G1: wrap() buckets on the URL's own host (the real TCP destination),
# never the Host: header -- a host-header/xfh-reflect or cors/reflect-origin
# template sends many DIFFERENT header values to one real destination; keying
# the rate bucket on the header fragmented one destination's ceiling into one
# bucket per header value (up to a 4x per-host overshoot before the apex
# bucket caught it). scope_gate.py's own SSRF reasoning (a Host: header IS
# the real destination for a request-smuggling/SSRF-via-host-header payload)
# is about SCOPE, not RATE -- the TCP connection (and therefore the real
# wire load) always lands on the URL's own authority regardless of what
# Host: header rides along in it.

def test_wrap_paces_by_url_host_even_with_different_host_headers(fake):
    # Same URL, three DIFFERENT Host: header values (the host-header-
    # injection/xfh-reflect template shape) -- must all share ONE bucket,
    # not three, since they are the same real TCP destination.
    p = Pacer(per_host_rps=1.0, per_apex_rps=99.0, clock=fake.now, sleep_fn=fake.sleep)

    def real_send_fn(method, url, headers, body):
        return {"status": 200}

    wrapped = p.wrap(real_send_fn)
    wrapped("GET", "https://api.example.com/x", {"Host": "victim1.example.com"}, None)
    before = fake.now_s
    wrapped("GET", "https://api.example.com/x", {"Host": "victim2.example.com"}, None)
    assert fake.now_s > before, "a different Host: header must not escape the same URL's bucket"
    assert set(p.stats()["per_host"]) == {"api.example.com"}


def test_wrap_does_not_let_a_host_header_escape_its_url_bucket(fake):
    # The flip side: the SAME Host: header value sent to two DIFFERENT real
    # URLs must NOT share a bucket -- they are two distinct TCP
    # destinations, so one must not pace the other.
    p = Pacer(per_host_rps=1.0, per_apex_rps=99.0, clock=fake.now, sleep_fn=fake.sleep)

    def real_send_fn(method, url, headers, body):
        return {"status": 200}

    wrapped = p.wrap(real_send_fn)
    wrapped("GET", "https://api-a.example.com/x", {"Host": "victim.example.com"}, None)
    before = fake.now_s
    wrapped("GET", "https://api-b.example.com/x", {"Host": "victim.example.com"}, None)
    assert fake.now_s == before, "two different real destinations must not share a bucket"
    assert set(p.stats()["per_host"]) == {"api-a.example.com", "api-b.example.com"}


def test_wrap_passes_the_response_through_unchanged(fake):
    p = Pacer(per_host_rps=2.0, per_apex_rps=8.0, clock=fake.now, sleep_fn=fake.sleep)

    def real_send_fn(method, url, headers, body):
        return {"status": 200, "url": url}

    wrapped = p.wrap(real_send_fn)
    result = wrapped("GET", "https://h.example.com/path", {}, None)
    assert result == {"status": 200, "url": "https://h.example.com/path"}
    assert p.stats()["acquired"] == 1


def test_a_dead_host_does_not_stall_other_hosts(fake):
    p = Pacer(per_host_rps=2.0, per_apex_rps=8.0, clock=fake.now, sleep_fn=fake.sleep)

    def real_send_fn(method, url, headers, body):
        if "dead" in url:
            raise TimeoutError("dead host never responds")
        return "ok"

    wrapped = p.wrap(real_send_fn)
    with pytest.raises(TimeoutError):
        wrapped("GET", "https://dead.example.com/x", {}, None)
    assert wrapped("GET", "https://live.example.com/x", {}, None) == "ok"


def test_wrap_does_not_swallow_inner_exceptions(fake):
    p = Pacer(per_host_rps=2.0, per_apex_rps=8.0, clock=fake.now, sleep_fn=fake.sleep)

    def real_send_fn(method, url, headers, body):
        raise ValueError("boom")

    wrapped = p.wrap(real_send_fn)
    with pytest.raises(ValueError):
        wrapped("GET", "https://h.example.com/x", {}, None)


def test_wrap_accepts_an_explicit_host_of_override(fake):
    p = Pacer(per_host_rps=1.0, per_apex_rps=99.0, clock=fake.now, sleep_fn=fake.sleep)

    def real_send_fn(method, url, headers, body):
        return "ok"

    # Two distinct URLs that the override forces onto ONE bucket: the
    # second call must pace as though it were the same host, proving the
    # extractor -- not the URL's own authority -- decided the key.
    wrapped = p.wrap(real_send_fn, host_of=lambda method, url, headers, body: "forced-host")
    wrapped("GET", "https://one.example.com/x", {}, None)
    before = fake.now_s
    wrapped("GET", "https://two.example.com/y", {}, None)
    assert fake.now_s > before
    assert p.stats()["per_host"] == {"forced-host": 2}


# --- Findings 2/4/7/9: Pacer must be safe under real concurrency (the
# repo already sends through ThreadPoolExecutor paths: agent/replay.py's
# sweep, agent/wave.py's HUNT_WAVE_WIDTH-wide hunt waves). These use the
# REAL clock/sleep (not the fake) because the bug is a race between threads
# racing the lock, which a single-threaded fake can't exercise.

def test_concurrent_acquire_same_host_is_serialized_not_a_thundering_herd():
    # Without a lock, N threads all read wait_time()==0 (or the same wait)
    # before any of them consumes, so they all fire together -- this test
    # asserts the wall-clock span matches real per-host serialization
    # instead of one synchronized burst.
    rps = 40.0  # small interval (0.025s) keeps the test fast
    n_threads = 8
    p = Pacer(per_host_rps=rps, per_apex_rps=1000.0)

    barrier = threading.Barrier(n_threads)

    def worker():
        barrier.wait()
        p.acquire("same-host")

    start = time.monotonic()
    threads = [threading.Thread(target=worker) for _ in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    span = time.monotonic() - start

    min_expected = (n_threads - 1) / rps
    assert span >= min_expected * 0.8  # generous slack for scheduler jitter
    assert p.stats()["acquired"] == n_threads
    assert p.stats()["per_host"] == {"same-host": n_threads}


def test_concurrent_acquire_different_hosts_do_not_block_each_other():
    # A saturated host's thread sleeping must not hold up a different
    # host's reservation -- the lock may only guard the brief bookkeeping,
    # never the sleep itself.
    p = Pacer(per_host_rps=1.0, per_apex_rps=1000.0)

    results = {}

    def hammer_host_a():
        results["a1"] = p.acquire("a")
        results["a2"] = p.acquire("a")  # this one must wait ~1s

    def probe_host_b():
        # Give the hammer thread a moment to start its (slow) second
        # acquire on host "a" before we try host "b".
        time.sleep(0.05)
        start = time.monotonic()
        p.acquire("b")
        results["b_span"] = time.monotonic() - start

    t1 = threading.Thread(target=hammer_host_a)
    t2 = threading.Thread(target=probe_host_b)
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    # Host b's own acquire must return promptly even though host a's thread
    # is mid-sleep for ~1s -- it must not have been blocked behind a's wait.
    assert results["b_span"] < 0.5


def test_concurrent_acquires_receive_distinct_increasing_waits():
    rps = 20.0  # 0.05s interval
    n = 6
    p = Pacer(per_host_rps=rps, per_apex_rps=1000.0)
    waits = []
    lock = threading.Lock()
    barrier = threading.Barrier(n)

    def worker():
        barrier.wait()
        w = p.acquire("host")
        with lock:
            waits.append(w)

    threads = [threading.Thread(target=worker) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    waits.sort()
    # One caller gets in free (wait ~0); every other one must have been
    # reserved a DISTINCT, increasing slot -- not all reading the same
    # pre-consume state and sleeping the same amount.
    assert waits[0] == pytest.approx(0.0, abs=1e-3)
    for i in range(1, n):
        assert waits[i] > waits[i - 1] - 1e-3  # non-decreasing, real spread
    assert waits[-1] >= ((n - 1) / rps) * 0.6


# --- D6 (Stage-5 correction round): deadline-bounded acquire/acquire_many --
# F2: a worker parked inside acquire_many's sleep_fn could wake up and launch
# the real tool AFTER the wave that reserved its budget had already given up
# -- unaccounted, outside the phase that reserved it. `deadline=` makes the
# pacer raise instead of sleeping past it, so the caller skips the dispatch
# rather than launching it late.

def test_acquire_raises_when_wait_would_exceed_deadline(fake):
    from amaterasu.agent.pacer import PacerDeadlineExceeded

    p = Pacer(per_host_rps=1.0, per_apex_rps=8.0, clock=fake.now, sleep_fn=fake.sleep)
    p.acquire("h")   # saturates the host bucket -- the next acquire must wait ~1s
    with pytest.raises(PacerDeadlineExceeded):
        p.acquire("h", deadline=fake.now())   # deadline is NOW -- any wait exceeds it


def test_acquire_does_not_sleep_when_it_would_raise(fake):
    """The caller must never observe a sleep immediately followed by a
    deadline failure -- the exception fires BEFORE sleep_fn is called, so a
    dispatch that would be skipped costs zero wall-clock time."""
    from amaterasu.agent.pacer import PacerDeadlineExceeded

    p = Pacer(per_host_rps=1.0, per_apex_rps=8.0, clock=fake.now, sleep_fn=fake.sleep)
    p.acquire("h")
    before = fake.now()
    with pytest.raises(PacerDeadlineExceeded):
        p.acquire("h", deadline=fake.now())
    assert fake.now() == before, "sleep_fn ran even though the deadline was exceeded"


def test_acquire_succeeds_when_deadline_has_enough_room(fake):
    p = Pacer(per_host_rps=1.0, per_apex_rps=8.0, clock=fake.now, sleep_fn=fake.sleep)
    p.acquire("h")
    # The next acquire needs ~1s; a deadline far in the future must not raise.
    wait = p.acquire("h", deadline=fake.now() + 100.0)
    assert wait > 0.0


def test_acquire_many_raises_when_the_final_reservation_exceeds_deadline(fake):
    from amaterasu.agent.pacer import PacerDeadlineExceeded

    p = Pacer(per_host_rps=1.0, per_apex_rps=1000.0, clock=fake.now, sleep_fn=fake.sleep)
    with pytest.raises(PacerDeadlineExceeded):
        # 5 tokens at 1 rps needs ~4s of wait for the 5th -- a deadline of 1s
        # from now cannot be honored.
        p.acquire_many("h", 5, deadline=fake.now() + 1.0)


def test_acquire_many_succeeds_within_a_generous_deadline(fake):
    p = Pacer(per_host_rps=1.0, per_apex_rps=1000.0, clock=fake.now, sleep_fn=fake.sleep)
    wait = p.acquire_many("h", 5, deadline=fake.now() + 1000.0)
    assert wait > 0.0


def test_deadline_none_preserves_the_old_unbounded_behavior(fake):
    """Every existing caller omits `deadline` -- must behave byte-identical
    to before this change (no raise, however long the wait)."""
    p = Pacer(per_host_rps=1.0, per_apex_rps=1000.0, clock=fake.now, sleep_fn=fake.sleep)
    wait = p.acquire_many("h", 50)   # would need ~49s -- must not raise
    assert wait > 0.0
