"""Slice 2: deterministic read-only race oracle for the validate gate.

A race/anti-automation candidate surfaced by the normal hunt gets no deterministic
evidence today (impact_validation is authz-only), so it falls to a read-only LLM
validate that cannot demonstrate the race and dies at `detect`. race_check fires a
bounded READ burst (replay.burst confirm=False — replay's destructive gate refuses
non-idempotent, so it can never mutate) and hands the verdict to the 7-Q gate."""
import pytest

from amaterasu.agent import race_validation, replay as replay_mod


class _Gate:
    def allows(self, host):  # scope gate stand-in
        return True


def _cand(vuln_class="race", method="GET", url="https://h/api/coupon/check"):
    return {"vuln_class": vuln_class, "method": method, "url": url}


def test_skip_reason_not_race():
    assert race_validation.skip_reason(
        _cand(vuln_class="idor"), send_fn=lambda *a: {}) == "not_race"


def test_skip_reason_non_idempotent():
    # a mutating race (POST) is human-run (h1-race) per ROE — never a read burst
    assert race_validation.skip_reason(
        _cand(method="POST"), send_fn=lambda *a: {}) == "non_idempotent"


def test_skip_reason_no_transport():
    assert race_validation.skip_reason(_cand(), send_fn=None) == "no_transport"


def test_skip_reason_no_url():
    assert race_validation.skip_reason(
        _cand(url=""), send_fn=lambda *a: {}) == "no_url"


def test_skip_reason_runs():
    assert race_validation.skip_reason(_cand(), send_fn=lambda *a: {}) is None


def test_race_check_signal():
    # 5 concurrent 2xx reads, expected_max defaults to 1 -> race window
    ex = lambda shots, *, timeout: [{"status": 200}] * 5
    out = race_validation.race_check(
        _cand(), scope_gate=_Gate(), send_fn=lambda *a: {"status": 200}, executor=ex)
    assert out["ran"] is True
    assert out["verdict"]["confidence"] == "strong"
    assert out["verdict"]["signal"] is True


def test_race_check_no_signal():
    ex = lambda shots, *, timeout: [{"status": 200}, {"status": 429}]
    out = race_validation.race_check(
        _cand(), scope_gate=_Gate(), send_fn=lambda *a: {"status": 429}, executor=ex)
    assert out["ran"] is True
    assert out["verdict"]["confidence"] == "none"
    assert out["verdict"]["signal"] is False


def test_race_check_confirm_false(monkeypatch):
    seen = {}

    def _spy(instance, **kw):
        seen.update(kw)
        return {"mode": "burst", "confidence": "none", "signal": False, "why": "x"}

    monkeypatch.setattr(replay_mod, "burst", _spy)
    race_validation.race_check(_cand(), scope_gate=_Gate(), send_fn=lambda *a: {})
    assert seen.get("confirm") is False   # read-only guarantee


def test_race_check_fail_safe(monkeypatch):
    def _boom(*a, **k):
        raise RuntimeError("burst blew up")
    monkeypatch.setattr(replay_mod, "burst", _boom)
    assert race_validation.race_check(
        _cand(), scope_gate=_Gate(), send_fn=lambda *a: {}) is None
