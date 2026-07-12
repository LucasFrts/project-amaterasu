from amaterasu.agent.burp_egress import (
    strip_ip, is_public_ip, find_listener_pid, burp_leak_conns,
)

# Real ss output captured during the stripchat 2026-07-10 leak incident.
LEAK_SS = """\
ESTAB 0 0 [::ffff:192.168.3.43]:57124 [::ffff:104.17.117.12]:443 users:(("java",pid=19283,fd=107))
ESTAB 0 0 [::ffff:127.0.0.1]:9876 [::ffff:127.0.0.1]:58100 users:(("java",pid=19283,fd=105))
ESTAB 0 0 [::ffff:127.0.0.1]:58100 [::ffff:127.0.0.1]:9876 users:(("java",pid=20417,fd=10))
"""

# What a correctly egress-chained Burp looks like: only loopback (haproxy + MCP).
CHAINED_SS = """\
ESTAB 0 0 [::ffff:127.0.0.1]:57124 [::ffff:127.0.0.1]:8888 users:(("java",pid=19283,fd=107))
ESTAB 0 0 [::ffff:127.0.0.1]:9876 [::ffff:127.0.0.1]:58100 users:(("java",pid=19283,fd=105))
"""

LISTEN_SS = 'LISTEN 0 4096 [::ffff:127.0.0.1]:9876 *:* users:(("java",pid=19283,fd=104))'


def test_strip_ip_v4mapped_and_plain():
    assert strip_ip("[::ffff:104.17.117.12]:443") == "104.17.117.12"
    assert strip_ip("10.0.0.1:80") == "10.0.0.1"
    assert strip_ip("[::ffff:127.0.0.1]:8888") == "127.0.0.1"


def test_is_public_ip():
    assert is_public_ip("104.17.117.12") is True     # Cloudflare
    assert is_public_ip("127.0.0.1") is False
    assert is_public_ip("192.168.3.43") is False
    assert is_public_ip("10.0.0.1") is False
    assert is_public_ip("172.20.0.5") is False        # docker net
    assert is_public_ip("not-an-ip") is False


def test_find_listener_pid():
    assert find_listener_pid(LISTEN_SS, 9876) == 19283
    assert find_listener_pid(LISTEN_SS, 9999) is None


def test_leak_detected_on_direct_public_conn():
    leaks = burp_leak_conns(LEAK_SS, burp_pid=19283)
    assert leaks == [("104.17.117.12", "443")]


def test_no_leak_when_chained_to_loopback_only():
    assert burp_leak_conns(CHAINED_SS, burp_pid=19283) == []


def test_other_pid_public_conn_is_not_burp_leak():
    # A public conn owned by a different pid must not be attributed to Burp.
    ss = 'ESTAB 0 0 [::ffff:192.168.3.43]:5000 [::ffff:8.8.8.8]:443 users:(("firefox",pid=999,fd=1))'
    assert burp_leak_conns(ss, burp_pid=19283) == []
