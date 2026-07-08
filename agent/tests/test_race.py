from amaterasu.agent import replay
from amaterasu.agent.scope_gate import ScopeGate

CTX_A = {"name": "userA", "cookies": {"sid": "A"}, "headers": {},
         "origin_apex": "x.test"}
GET_INST = {"method": "GET", "url": "https://x.test/api/claim/8412",
            "headers": {}, "body": None}
POST_INST = {**GET_INST, "method": "POST"}


def _seq_executor(shots, *, timeout):
    # deterministic: run each shot in order, no real threads
    return [s() for s in shots]


def _always(status):
    def send_fn(method, url, headers, body):
        return {"status": status, "headers": {}, "body": ""}
    return send_fn


def _first_ok_then_429():
    state = {"n": 0}

    def send_fn(method, url, headers, body):
        state["n"] += 1
        return {"status": 200 if state["n"] == 1 else 429, "headers": {}, "body": ""}
    return send_fn


def test_default_executor_runs_all_in_order():
    assert replay._default_executor([lambda: 1, lambda: 2, lambda: 3], timeout=2) == [1, 2, 3]


def test_burst_signals_when_more_than_one_success():
    v = replay.burst(GET_INST, identity=CTX_A, scope_gate=ScopeGate(["x.test"]),
                     send_fn=_always(200), n=3, executor=_seq_executor)
    assert v["vuln_class"] == "race" and v["mode"] == "burst"
    assert v["successes"] == 3 and v["signal"] is True and v["confidence"] == "strong"


def test_burst_no_signal_when_rate_limited_to_one():
    v = replay.burst(GET_INST, identity=CTX_A, scope_gate=ScopeGate(["x.test"]),
                     send_fn=_first_ok_then_429(), n=3, executor=_seq_executor)
    assert v["successes"] == 1 and v["signal"] is False and v["confidence"] == "none"


def test_burst_destructive_without_confirm_refuses_all():
    v = replay.burst(POST_INST, identity=CTX_A, scope_gate=ScopeGate(["x.test"]),
                     send_fn=_always(200), n=3, executor=_seq_executor)
    assert v["successes"] == 0 and v["signal"] is False
    assert v["statuses"] == ["refused", "refused", "refused"]


CTX_B = {"name": "userB", "cookies": {"sid": "B"}, "headers": {},
         "origin_apex": "x.test"}


def _cookie_recorder():
    seen = []

    def send_fn(method, url, headers, body):
        seen.append(headers.get("Cookie"))
        return {"status": 200, "headers": {}, "body": ""}
    return send_fn, seen


def test_cross_burst_alternates_two_identities():
    send_fn, seen = _cookie_recorder()
    v = replay.cross_burst(GET_INST, owner_identity=CTX_A, other_identity=CTX_B,
                           scope_gate=ScopeGate(["x.test"]), send_fn=send_fn,
                           n=4, executor=_seq_executor)
    # even idx -> A, odd idx -> B (guards the closure late-binding bug too)
    assert seen == ["sid=A", "sid=B", "sid=A", "sid=B"]
    assert v["mode"] == "cross-burst" and v["successes"] == 4 and v["signal"] is True


def test_sequence_flags_anomaly_when_expected_deny_succeeds():
    steps = [{"instance": GET_INST, "identity": CTX_A},
             {"instance": GET_INST, "identity": CTX_A, "expect_deny": True}]
    v = replay.sequence(steps, scope_gate=ScopeGate(["x.test"]), send_fn=_always(200))
    assert v["mode"] == "sequence" and v["signal"] is True
    assert v["steps"][1]["anomaly"] is True and v["confidence"] == "strong"


def test_sequence_no_anomaly_when_expected_deny_is_denied():
    steps = [{"instance": GET_INST, "identity": CTX_A, "expect_deny": True}]
    v = replay.sequence(steps, scope_gate=ScopeGate(["x.test"]), send_fn=_always(403))
    assert v["signal"] is False and v["steps"][0]["anomaly"] is False


def test_sequence_respects_max_steps():
    steps = [{"instance": GET_INST, "identity": CTX_A} for _ in range(10)]
    v = replay.sequence(steps, scope_gate=ScopeGate(["x.test"]), send_fn=_always(200),
                        max_steps=3)
    assert len(v["steps"]) == 3


def test_sequence_destructive_step_refused_is_not_anomaly():
    steps = [{"instance": POST_INST, "identity": CTX_A, "expect_deny": True}]
    v = replay.sequence(steps, scope_gate=ScopeGate(["x.test"]), send_fn=_always(200))
    assert v["steps"][0]["refused"] == "destructive-needs-confirm"
    assert v["steps"][0]["anomaly"] is False and v["signal"] is False


def test_default_executor_bounds_whole_batch_timeout():
    import time
    # one fast shot, one that sleeps well past the batch timeout -> the slow shot's
    # slot is None (not waited on), order preserved, and the call returns promptly.
    started = time.monotonic()
    out = replay._default_executor(
        [lambda: "fast", lambda: (time.sleep(0.5), "slow")[1]], timeout=0.05)
    elapsed = time.monotonic() - started
    assert out[0] == "fast" and out[1] is None      # slow shot timed out -> None
    assert elapsed < 0.4                            # whole batch bounded, not 0.5+
