"""Slice 2: deterministic read-only race oracle for the validate gate.

A race/anti-automation candidate surfaced by the normal hunt gets no deterministic
evidence today (impact_validation is authz-only), so it falls to a read-only LLM
validate that cannot demonstrate the race and dies at `detect`.

The oracle is a SERIAL-BASELINE DIFFERENTIAL, not a bare success count: it first
probes the endpoint serially to see how many repeats the server allows, then fires
a bounded concurrent READ burst (replay.burst confirm=False — never mutates). It
only signals a race when concurrency defeats a limit the serial probe actually
observed. A plain endpoint that serves every read is NOT a race — the key FP guard
(a success-count-vs-1 oracle fabricated a race on every live GET)."""
from amaterasu.agent import race_validation, replay as replay_mod


class _Gate:
    def allows(self, host):
        return True


def _cand(vuln_class="race", method="GET", url="https://h/api/coupon/check"):
    return {"vuln_class": vuln_class, "method": method, "url": url}


def _scripted_send(statuses):
    """send_fn returning a scripted status per call (serial baseline), 200 after."""
    it = iter(statuses)

    def fn(method, url, headers, body):
        try:
            s = next(it)
        except StopIteration:
            s = 200
        return {"status": s, "headers": {}, "body": ""}
    return fn


def _no_burst_executor(shots, *, timeout):
    raise AssertionError("burst executor must not run when no serial limit was observed")


# ── skip_reason ──────────────────────────────────────────────────────────────
def test_skip_reason_not_race():
    assert race_validation.skip_reason(
        _cand(vuln_class="idor"), send_fn=lambda *a: {}) == "not_race"


def test_skip_reason_non_idempotent():
    assert race_validation.skip_reason(
        _cand(method="POST"), send_fn=lambda *a: {}) == "non_idempotent"


def test_skip_reason_no_transport():
    assert race_validation.skip_reason(_cand(), send_fn=None) == "no_transport"


def test_skip_reason_no_url():
    assert race_validation.skip_reason(
        _cand(url=""), send_fn=lambda *a: {}) == "no_url"


def test_skip_reason_runs():
    assert race_validation.skip_reason(_cand(), send_fn=lambda *a: {}) is None


# ── race_check differential ───────────────────────────────────────────────────
def test_race_check_signal_when_concurrency_defeats_serial_limit():
    # serial: 1st read OK, 2nd blocked -> a per-request limit of 1 exists.
    # concurrent burst gets 5 successes > 1 -> genuine race window.
    send = _scripted_send([200, 429])
    ex = lambda shots, *, timeout: [{"status": 200}] * 5
    out = race_validation.race_check(_cand(), scope_gate=_Gate(), send_fn=send, executor=ex)
    assert out["ran"] is True
    assert out["verdict"]["signal"] is True
    assert out["verdict"]["confidence"] == "strong"


def test_race_check_no_signal_when_no_serial_limit():
    # F1 regression: every read succeeds -> NOT a race. The burst must not even run,
    # and the verdict must NOT be strong (the old oracle fabricated strong here).
    send = _scripted_send([200, 200])
    out = race_validation.race_check(
        _cand(), scope_gate=_Gate(), send_fn=send, executor=_no_burst_executor)
    assert out["ran"] is True
    assert out["verdict"]["signal"] is False
    assert out["verdict"]["confidence"] != "strong"


def test_race_check_baseline_unreadable_no_signal():
    # endpoint not readable at all -> cannot evidence a race, neutral (no burst)
    send = _scripted_send([403, 403])
    out = race_validation.race_check(
        _cand(), scope_gate=_Gate(), send_fn=send, executor=_no_burst_executor)
    assert out["ran"] is True
    assert out["verdict"]["signal"] is False


def test_race_check_confirm_false(monkeypatch):
    seen = {}

    def _spy(instance, **kw):
        seen.update(kw)
        return {"mode": "burst", "confidence": "none", "signal": False, "why": "x"}

    monkeypatch.setattr(replay_mod, "burst", _spy)
    # serial [200,429] -> allowed=1 -> burst fires
    race_validation.race_check(_cand(), scope_gate=_Gate(),
                               send_fn=_scripted_send([200, 429]))
    assert seen.get("confirm") is False   # read-only guarantee


def test_race_check_fail_safe(monkeypatch):
    def _boom(*a, **k):
        raise RuntimeError("burst blew up")
    monkeypatch.setattr(replay_mod, "burst", _boom)
    assert race_validation.race_check(
        _cand(), scope_gate=_Gate(), send_fn=_scripted_send([200, 429])) is None
