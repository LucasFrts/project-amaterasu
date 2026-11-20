"""Tests for the deterministic account/username-enumeration oracle.

Enumeration = a STABLE, REPEATABLE structural difference between the app's
response to a KNOWN-VALID identifier and to a RANDOM-INVALID one on an
auth-adjacent endpoint. The whole point of these tests is the FP-safety
contract: a one-off / jitter difference must NOT confirm, and identical
responses (good constant-time design) must NOT confirm.
"""
from __future__ import annotations

from amaterasu.agent.battery import account_enum as ae
from amaterasu.agent.battery import oracle as oracle_mod
from amaterasu.agent.battery.schema import OracleSpec


def _r(status, body):
    return {"status": status, "body": body}


# A realistic pair: forgot-password discloses existence via status + message.
VALID = _r(200, '{"message":"A reset link has been sent to your email."}')
INVALID = _r(404, '{"error":"We could not find an account with that email."}')
# Constant-time / safe design: identical response regardless of existence.
SAFE = _r(200, '{"message":"If an account exists, a reset link has been sent."}')


# --- module-level judge() --------------------------------------------------

def test_repeatable_status_diff_confirms_strong():
    """Same status differential (200 vs 404) across 2 rounds -> strong."""
    resp = [VALID, INVALID, VALID, INVALID]
    v = ae.judge(resp)
    assert v["hit"] is True
    assert v["tier"] == "strong"
    assert v["evidence"]["repeatable"] is True


def test_identical_responses_not_confirmed():
    """Constant-time design: valid and invalid identical -> NOT enumeration."""
    resp = [SAFE, SAFE, SAFE, SAFE]
    v = ae.judge(resp)
    assert v["hit"] is False
    assert v["tier"] == "none"


def test_one_off_diff_does_not_confirm():
    """A difference in round 1 that VANISHES in round 2 (jitter) -> weak, not
    strong. This is the core FP guard: a non-repeating diff is never confirmed."""
    resp = [VALID, INVALID, SAFE, SAFE]  # round 2 identical
    v = ae.judge(resp)
    assert v["hit"] is True
    assert v["tier"] == "weak"  # a lead, never auto-confirmed
    assert v["evidence"]["repeatable"] is False


def test_inconsistent_diff_direction_does_not_confirm():
    """Round 1 says valid=200/invalid=404, round 2 flips to valid=200/invalid=403
    -> discriminator not identical across rounds -> weak, not strong."""
    resp = [VALID, _r(404, "x"), VALID, _r(403, "y")]
    v = ae.judge(resp)
    assert v["tier"] == "weak"


def test_single_round_is_weak_not_strong():
    """Exactly one valid/invalid pair = no re-test possible -> weak at most."""
    resp = [VALID, INVALID]
    v = ae.judge(resp)
    assert v["hit"] is True
    assert v["tier"] == "weak"


def test_body_shape_diff_confirms_when_status_equal():
    """Same status, but body shape differs structurally (below sim threshold)
    and repeats -> strong (message-based enumeration)."""
    valid = _r(200, '{"status":"sent","email":"known"}')
    invalid = _r(200, '{"status":"error","reason":"no such account registered here at all"}')
    resp = [valid, invalid, valid, invalid]
    v = ae.judge(resp)
    assert v["tier"] == "strong"
    assert list(v["evidence"]["discriminator"])[0] == "body"


def test_marker_distinguishes_when_status_and_sim_equal():
    """A valid/invalid-distinguishing marker present only on one side,
    repeatably -> strong, even when status matches."""
    valid = _r(200, "welcome back USER_EXISTS token padding padding padding padding")
    invalid = _r(200, "welcome back ACCOUNT_MISSING token padding padding padding padding")
    resp = [valid, invalid, valid, invalid]
    v = ae.judge(resp, marker="USER_EXISTS")
    assert v["tier"] == "strong"
    assert list(v["evidence"]["discriminator"])[0] == "marker"


def test_timing_is_ignored():
    """elapsed_ms differences must never drive a verdict (timing is OUT)."""
    slow_valid = {"status": 200, "body": "same body here padding padding", "elapsed_ms": 5000}
    fast_invalid = {"status": 200, "body": "same body here padding padding", "elapsed_ms": 10}
    resp = [slow_valid, fast_invalid, slow_valid, fast_invalid]
    v = ae.judge(resp)
    assert v["hit"] is False  # identical bodies+status -> not enumerable despite latency gap


# --- probe builder (generic, surface-sourced valid identifier) -------------

def test_build_probe_payloads_alternates_valid_invalid():
    payloads = ae.build_probe_payloads("alice@victim.com", tokens=["t1", "t2"])
    assert payloads[0] == "alice@victim.com"      # valid round 1
    assert payloads[2] == "alice@victim.com"      # valid round 2
    assert payloads[1] != payloads[3]             # fresh random invalid each round
    assert "@victim.com" in payloads[1]           # invalid is shaped like valid (same domain)


def test_random_invalid_shaped_like_valid_bare_username():
    inv = ae.random_invalid_identifier("alice", "tok")
    assert "@" not in inv  # bare username stays bare


def test_build_probe_requires_valid_identifier():
    """Generic contract: no surface/session identifier -> no probes (never
    fabricate a 'valid' identifier)."""
    assert ae.build_probe_payloads("", tokens=["t1"]) == []
    assert ae.build_probe_payloads(None, tokens=["t1"]) == []


def test_auth_adjacent_endpoint_detection():
    """Discovery is generic: path/param tokens, not a hardcoded host."""
    assert ae.is_auth_adjacent_path("/api/v2/forgot-password")
    assert ae.is_auth_adjacent_path("/users/resend-verification")
    assert ae.is_auth_adjacent_path("/account/register")
    assert ae.is_auth_adjacent_path("/login")
    assert not ae.is_auth_adjacent_path("/products/42")


# --- oracle.evaluate() integration -----------------------------------------

def test_oracle_dispatch_strong():
    spec = OracleSpec(type="account-enum")
    res = oracle_mod.evaluate(spec, baseline=None,
                              responses=[VALID, INVALID, VALID, INVALID], marker=None)
    assert res.hit is True
    assert res.tier == "strong"
    assert res.otype == "account-enum"


def test_oracle_dispatch_safe_design_not_confirmed():
    spec = OracleSpec(type="account-enum")
    res = oracle_mod.evaluate(spec, baseline=None,
                              responses=[SAFE, SAFE, SAFE, SAFE], marker=None)
    assert res.hit is False
    assert res.tier == "none"


def test_oracle_dispatch_not_gated_on_denial_status():
    """A 401/403 valid-probe response must still reach the account-enum oracle
    (it is exempt from the not-judgeable gate, like time/ssrf-metadata)."""
    valid = _r(401, '{"error":"wrong password"}')          # account exists
    invalid = _r(404, '{"error":"no such user"}')            # account missing
    spec = OracleSpec(type="account-enum")
    res = oracle_mod.evaluate(spec, baseline=None,
                              responses=[valid, invalid, valid, invalid], marker=None)
    assert res.hit is True
    assert res.tier == "strong"


def test_oracle_spec_marker_used_as_distinguisher():
    valid = _r(200, "x ACCOUNT_FOUND x padding padding padding padding padding")
    invalid = _r(200, "x NOT_REGISTERED x padding padding padding padding padding")
    spec = OracleSpec(type="account-enum", marker="ACCOUNT_FOUND")
    res = oracle_mod.evaluate(spec, baseline=None,
                              responses=[valid, invalid, valid, invalid], marker=None)
    assert res.tier == "strong"
