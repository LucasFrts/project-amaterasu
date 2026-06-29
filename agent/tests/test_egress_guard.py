from amaterasu.agent import egress_guard


def test_bootstrap_real_ip_ok():
    assert egress_guard.bootstrap_real_ip(bare_fetch_fn=lambda: "1.2.3.4") == "1.2.3.4"


def test_bootstrap_real_ip_failure_is_none():
    def boom():
        raise OSError("no network")
    assert egress_guard.bootstrap_real_ip(bare_fetch_fn=boom) is None
    # empty body is also "unknown"
    assert egress_guard.bootstrap_real_ip(bare_fetch_fn=lambda: "") is None


def test_egress_safe_truth_table():
    ok = dict(real_ip="1.1.1.1", connect_fn=lambda: True,
              proxy_fetch_fn=lambda: "9.9.9.9")
    assert egress_guard.egress_safe("proxy", **ok) is True            # reachable + exit != real

    bad_conn = {**ok, "connect_fn": lambda: False}
    assert egress_guard.egress_safe("proxy", **bad_conn) is False     # unreachable

    leak = {**ok, "proxy_fetch_fn": lambda: "1.1.1.1"}
    assert egress_guard.egress_safe("proxy", **leak) is False         # exit == real

    no_real = {**ok, "real_ip": None}
    assert egress_guard.egress_safe("proxy", **no_real) is False      # real ip unknown

    def boom():
        raise OSError("proxy down")
    no_exit = {**ok, "proxy_fetch_fn": boom}
    assert egress_guard.egress_safe("proxy", **no_exit) is False      # exit ip unknown


def test_build_vpn_check_fn_caches_real_ip_and_verdict():
    calls = {"bare": 0, "connect": 0, "proxy": 0}

    def bare():
        calls["bare"] += 1
        return "1.1.1.1"

    def connect():
        calls["connect"] += 1
        return True

    def proxy():
        calls["proxy"] += 1
        return "9.9.9.9"

    check = egress_guard.build_vpn_check_fn(
        "proxy", bare_fetch_fn=bare, connect_fn=connect, proxy_fetch_fn=proxy)
    assert check() is True
    assert check() is True
    assert calls == {"bare": 1, "connect": 1, "proxy": 1}   # all I/O ran once for the run
