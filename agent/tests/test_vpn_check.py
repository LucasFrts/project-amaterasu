from amaterasu.agent.vpn_check import (assert_not_real_ip, check_connectivity,
                                       egress_public_ip)


def test_check_connectivity_true_on_returncode_zero():
    class _P:
        returncode = 0
    assert check_connectivity("haproxy:8888", run_fn=lambda *a, **k: _P()) is True


def test_check_connectivity_false_on_nonzero():
    class _P:
        returncode = 1
    assert check_connectivity("haproxy:8888", run_fn=lambda *a, **k: _P()) is False


def test_check_connectivity_false_on_exception():
    def boom(*a, **k):
        raise OSError("no route")
    assert check_connectivity("haproxy:8888", run_fn=boom) is False


def test_egress_public_ip_returns_fetched_ip():
    assert egress_public_ip(fetch_fn=lambda: "203.0.113.9") == "203.0.113.9"


def test_egress_public_ip_none_on_fetch_failure():
    def boom():
        raise OSError("down")
    assert egress_public_ip(fetch_fn=boom) is None


def test_assert_not_real_ip_safe_when_different():
    assert assert_not_real_ip("203.0.113.9", "198.51.100.2") is True


def test_assert_not_real_ip_unsafe_when_same_or_missing():
    assert assert_not_real_ip("198.51.100.2", "198.51.100.2") is False
    assert assert_not_real_ip(None, "198.51.100.2") is False


def test_check_connectivity_scheme_prefix_stripped():
    """C1: PROXY_URL 'http://haproxy:8888' must not parse scheme as host."""
    captured = {}

    class _P:
        returncode = 0

    def rec(argv, **kw):
        captured["argv"] = argv
        return _P()

    result = check_connectivity("http://haproxy:8888", run_fn=rec)
    nc_argv = captured["argv"]
    assert result is True
    # host must be 'haproxy', NOT 'http'
    assert "haproxy" in nc_argv
    assert "8888" in nc_argv
    assert "http" not in nc_argv
    assert "//haproxy:8888" not in nc_argv
