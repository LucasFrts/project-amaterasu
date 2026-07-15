"""Spec 4 Task 1 — parallel wave executor: input-order-aligned, exception-isolating."""
import threading

from amaterasu.agent import wave as wave_mod


def test_width1_runs_inline_in_order():
    seen = []
    out = wave_mod.run_wave([1, 2, 3], lambda x: seen.append(x) or x * 10, width=1)
    assert seen == [1, 2, 3]                     # inline, in order
    assert out == [(1, 10), (2, 20), (3, 30)]


def test_widthN_results_aligned_to_input_order_despite_reordered_completion():
    # Force lead 0 to finish LAST: it waits on an event that lead 2 sets. Results must
    # still come back aligned to INPUT order (0,1,2), not completion order.
    ev = threading.Event()
    def hunt_one(x):
        if x == 0:
            ev.wait(timeout=5)
        if x == 2:
            ev.set()
        return x * 10
    out = wave_mod.run_wave([0, 1, 2], hunt_one, width=3)
    assert out == [(0, 0), (1, 10), (2, 20)]


def test_worker_exception_isolates_to_its_slot():
    def hunt_one(x):
        if x == 2:
            raise RuntimeError("boom")
        return x * 10
    out = wave_mod.run_wave([1, 2, 3], hunt_one, width=3)
    assert out == [(1, 10), (2, None), (3, 30)]  # bad slot -> None, neighbors intact


def test_empty_leads_returns_empty():
    assert wave_mod.run_wave([], lambda x: x, width=4) == []


def test_widthN_merge_order_is_input_order_for_deterministic_worker():
    # A deterministic worker + input-order merge => same result sequence at any width.
    leads = list(range(6))
    seq = wave_mod.run_wave(leads, lambda x: ("r", x), width=1)
    par = wave_mod.run_wave(leads, lambda x: ("r", x), width=4)
    assert seq == par                        # width-independent for a pure worker


# PB4c concurrency smoke — the exact width=4 anchors from the task-9 brief, locking
# order-preservation + one-worker-error-doesn't-abort before HUNT_WAVE_WIDTH's
# default flips from 1 to 4.

def test_run_wave_width4_preserves_input_order_under_concurrency():
    leads = list(range(8))

    def hunt_one(x):            # returns aligned regardless of completion order
        return x * 10

    out = wave_mod.run_wave(leads, hunt_one, width=4)
    assert [lead for lead, _ in out] == leads
    assert [res for _, res in out] == [x * 10 for x in leads]


def test_run_wave_one_worker_error_does_not_abort_wave():
    def hunt_one(x):
        if x == 3:
            raise RuntimeError("boom")
        return x

    out = wave_mod.run_wave(list(range(5)), hunt_one, width=4)
    assert out[3] == (3, None)                       # bad lead -> None slot
    assert [r for _, r in out if r is not None] == [0, 1, 2, 4]
