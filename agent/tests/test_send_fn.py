from amaterasu.agent import replay


def _http_ok(method, url, headers, body):
    return {"status": 200, "headers": {"x": "1"}, "body": "hello"}


def test_build_send_fn_refuses_on_egress_leak():
    # proxy exit IP == host IP -> leak -> refusing send_fn (fail-closed)
    sf = replay.build_send_fn(http_fn=_http_ok, ip_fn=lambda: ("1.2.3.4", "1.2.3.4"))
    out = sf("GET", "https://x.test/a", {}, None)
    assert out["refused"] == "egress-leak" and out["status"] == 0


def test_build_send_fn_sends_when_egress_clean():
    sf = replay.build_send_fn(http_fn=_http_ok, ip_fn=lambda: ("9.9.9.9", "1.2.3.4"))
    out = sf("GET", "https://x.test/a", {}, None)
    assert out["status"] == 200 and out["body"] == "hello"


def test_build_send_fn_send_error_is_refused_not_raised():
    def boom(method, url, headers, body):
        raise RuntimeError("conn reset")
    sf = replay.build_send_fn(http_fn=boom, ip_fn=lambda: ("9.9.9.9", "1.2.3.4"))
    out = sf("POST", "https://x.test/a", {}, "b")
    assert out["status"] == 0 and out["refused"].startswith("send-error")


def test_build_send_fn_skip_verify():
    sf = replay.build_send_fn(http_fn=_http_ok, verify_egress=False)
    assert sf("GET", "https://x.test/a", {}, None)["status"] == 200


def test_build_send_fn_loopback_egress_off_sends_direct(monkeypatch):
    """--egress off + loopback --target-base (eval): replay must skip the egress-leak
    check (loopback can't leak) and send DIRECT — otherwise the proxy path can't
    reach the host's localhost:3000 target (Bug 2)."""
    monkeypatch.setenv("AMATERASU_EGRESS", "off")
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "http://localhost:3000")
    called = {"ip": 0}

    def ip_fn():
        called["ip"] += 1
        return ("9.9.9.9", "1.2.3.4")

    sf = replay.build_send_fn(http_fn=_http_ok, ip_fn=ip_fn)
    out = sf("GET", "http://localhost:3000/", {}, None)
    assert called["ip"] == 0            # leak check skipped for loopback
    assert out["status"] == 200 and out["body"] == "hello"   # not refused


def test_build_send_fn_verifies_egress_for_real_target(monkeypatch):
    """A real internet target (egress != off) is unchanged: leak check still runs."""
    monkeypatch.setenv("AMATERASU_EGRESS", "proxy")
    monkeypatch.delenv("AMATERASU_TARGET_BASE", raising=False)
    called = {"ip": 0}

    def ip_fn():
        called["ip"] += 1
        return ("9.9.9.9", "1.2.3.4")

    replay.build_send_fn(http_fn=_http_ok, ip_fn=ip_fn)
    assert called["ip"] == 1


def test_worker_count_capped():
    from amaterasu.agent.config import REPLAY_MAX_CONCURRENCY
    assert replay._worker_count(1000) == REPLAY_MAX_CONCURRENCY
    assert replay._worker_count(1) == 1


def test_default_executor_runs_all_over_cap():
    # more shots than the concurrency cap -> still all run, order preserved
    shots = [(lambda i=i: i) for i in range(30)]
    assert replay._default_executor(shots, timeout=5) == list(range(30))
