from amaterasu.agent import egress_guard
from amaterasu.arsenal.config import CONTAINER as ARSENAL_CONTAINER


def test_bootstrap_real_ip_ok():
    assert egress_guard.bootstrap_real_ip(bare_fetch_fn=lambda: "1.2.3.4") == "1.2.3.4"


def test_bootstrap_real_ip_failure_is_none():
    def boom():
        raise OSError("no network")
    assert egress_guard.bootstrap_real_ip(bare_fetch_fn=boom) is None
    # empty body is also "unknown"
    assert egress_guard.bootstrap_real_ip(bare_fetch_fn=lambda: "") is None


def test_bootstrap_real_ip_retries_over_a_flaky_first_attempt():
    # A single flaky direct request must not fail-close the whole run: the
    # verdict is bootstrapped once and cached, so bare_fetch_fn gets the same
    # retry allowance as default_proxy_fetch_fn's flaky-relay retries.
    calls = {"n": 0}

    def flaky_then_ok():
        calls["n"] += 1
        if calls["n"] < 2:
            raise OSError("transient")
        return "1.2.3.4"

    assert egress_guard.bootstrap_real_ip(bare_fetch_fn=flaky_then_ok) == "1.2.3.4"
    assert calls["n"] == 2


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


def test_proxy_tier_defaults_run_inside_arsenal_container(monkeypatch):
    """Regression: the host can't resolve `haproxy` nor route the proton netns,
    so the proxy-tier exit-IP fetch and reachability probe MUST `docker exec`
    into the arsenal container — never hit a host-resolved name."""
    seen = []

    class _R:
        returncode = 0
        stdout = "9.9.9.9"

    monkeypatch.setattr(egress_guard.subprocess, "run",
                        lambda cmd, **kw: seen.append(cmd) or _R())

    assert egress_guard.default_proxy_fetch_fn("proxy")() == "9.9.9.9"
    assert egress_guard.default_connect_fn("proxy")() is True

    fetch_cmd, connect_cmd = seen
    assert fetch_cmd[:3] == ["docker", "exec", ARSENAL_CONTAINER]
    assert "-x" in fetch_cmd and egress_guard.PROXY_URL in fetch_cmd
    assert connect_cmd == ["docker", "exec", ARSENAL_CONTAINER, "true"]


def test_proxy_fetch_retries_over_flaky_relays(monkeypatch):
    """A single empty/slow VPNGate relay must not fail-close: the fetch retries
    over haproxy's rotation and returns the first non-empty body."""
    bodies = iter(["", "", "9.9.9.9"])

    class _R:
        def __init__(self, out):
            self.stdout = out

    monkeypatch.setattr(egress_guard.subprocess, "run",
                        lambda cmd, **kw: _R(next(bodies)))
    assert egress_guard.default_proxy_fetch_fn("proxy")() == "9.9.9.9"


def test_proxy_fetch_empty_after_all_attempts(monkeypatch):
    """All attempts empty -> "" (caller treats as egress down, fail-closed)."""
    monkeypatch.setattr(egress_guard.subprocess, "run",
                        lambda cmd, **kw: type("R", (), {"stdout": "  "})())
    assert egress_guard.default_proxy_fetch_fn("proxy")() == ""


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
